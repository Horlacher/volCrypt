//! Shared gather helpers.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::backend::{findmnt_df, lsblk, FsProbe};
use crate::model::MountPoint;

use super::Context;

/// Bounded parallel map: `workers` threads pull indices from a shared counter
/// and write results back by index, keeping output order deterministic.
pub(super) fn parallel_map<T, R>(items: &[T], workers: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R>
where
    T: Sync,
    R: Send,
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    let workers = workers.max(1).min(items.len().max(1));
    if workers == 1 || items.len() <= 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= items.len() {
                    break;
                }
                let value = f(&items[index]);
                results.lock().expect("parallel results lock")[index] = Some(value);
            });
        }
    });
    results
        .into_inner()
        .expect("parallel results lock")
        .into_iter()
        .map(|value| value.expect("every index filled"))
        .collect()
}

/// Path helper used by callers that want an absolute crypttab path.
pub fn absolute(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Resolve a container path to its block-graph devno, including loop devices
/// whose backing file is `container`.
pub(super) fn resolve_container_devno(
    ctx: &Context<'_>,
    graph: &lsblk::BlockGraph,
    container: Option<&str>,
) -> Option<String> {
    let loop_files = lsblk::loop_backing_files(ctx.runner);
    resolve_container_devno_with_loops(ctx.fs, graph, container, &loop_files)
}

/// [`resolve_container_devno`] with a precomputed loop-device/backing-file map.
pub(super) fn resolve_container_devno_with_loops(
    fs: &dyn FsProbe,
    graph: &lsblk::BlockGraph,
    container: Option<&str>,
    loop_files: &HashMap<String, String>,
) -> Option<String> {
    let container = container?;
    graph
        .devno_by_name(container)
        .or_else(|| findmnt_df::device_devno(graph, fs, container))
        .or_else(|| {
            let resolved = fs
                .resolve_link(container)
                .unwrap_or_else(|| container.to_string());
            let mut matches: Vec<(&String, &String)> = loop_files
                .iter()
                .filter(|(_, backing)| {
                    let backing_resolved = fs
                        .resolve_link(backing)
                        .unwrap_or_else(|| (*backing).clone());
                    *backing == container || backing_resolved == resolved
                })
                .collect();
            matches.sort_by(|a, b| crate::render::table::natural_cmp(a.0, b.0));
            matches.into_iter().find_map(|(loop_dev, _)| {
                graph
                    .devno_by_name(loop_dev)
                    .or_else(|| findmnt_df::device_devno(graph, fs, loop_dev))
            })
        })
}

/// Walk up while a device has exactly one parent: disk → partition → ... .
/// A multi-parent device (md/raid/multipath) stops the walk at the fork so
/// one arbitrary parent is not picked.
fn topmost_linear_ancestor(graph: &lsblk::BlockGraph, devno: &str) -> String {
    let mut current = devno.to_string();
    let mut seen = Vec::new();
    while seen.iter().all(|name| name != &current) {
        seen.push(current.clone());
        match graph.parents_of(&current) {
            [parent] => current = parent.clone(),
            _ => break,
        }
    }
    current
}

/// Physical chain down to a closed volume's container: from the topmost
/// linear ancestor to the container itself. The container is the last layer,
/// so nothing inside the encrypted payload is walked.
pub(super) fn container_stack_nodes(
    graph: &lsblk::BlockGraph,
    container_devno: &str,
) -> Vec<crate::model::StackNode> {
    let root = topmost_linear_ancestor(graph, container_devno);
    graph.stack_nodes(&root, container_devno)
}

/// Prefix mount stacks with the container/loop path down to the open mapper.
pub(super) fn prefix_mount_stacks(
    graph: &lsblk::BlockGraph,
    mapper_devno: Option<&str>,
    container_devno: Option<&str>,
    mounts: &mut [MountPoint],
) {
    let (Some(mapper_devno), Some(container_devno)) = (mapper_devno, container_devno) else {
        return;
    };
    if container_devno == mapper_devno {
        return;
    }
    let root_devno = topmost_linear_ancestor(graph, container_devno);
    let mut path = graph.path_devnos(&root_devno, mapper_devno);
    if path.last().is_some_and(|last| last == mapper_devno) {
        path.pop();
    }
    if path.is_empty() {
        return;
    }
    let prefix: Vec<String> = path
        .iter()
        .map(|devno| {
            graph
                .node_by_devno(devno)
                .map(|node| node.display.clone())
                .unwrap_or_else(|| devno.clone())
        })
        .collect();
    let prefix_nodes: Vec<crate::model::StackNode> = path
        .iter()
        .filter_map(|devno| graph.stack_node(devno))
        .collect();
    for mount in mounts {
        let mut stack = prefix.clone();
        stack.extend(mount.stack.clone());
        mount.stack = stack;
        let mut stack_nodes = prefix_nodes.clone();
        stack_nodes.extend(mount.stack_nodes.clone());
        mount.stack_nodes = stack_nodes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::CommandOutput;
    use crate::testkit::{FakeFs, MockRunner};

    fn mount(stack: &[&str]) -> MountPoint {
        MountPoint {
            target: "/data".into(),
            source: "/dev/mapper/c".into(),
            fstype: Some("ext4".into()),
            options: None,
            label: None,
            uuid: None,
            df: None,
            capacity_key: Some("fs:253:1".into()),
            fsroot: None,
            stack: stack.iter().map(|name| name.to_string()).collect(),
            stack_nodes: Vec::new(),
        }
    }

    /// Block graph `a -> b -> c` (part -> lvm -> crypt).
    fn chain_graph() -> lsblk::BlockGraph {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|arg| arg.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"a\" KNAME=\"a\" TYPE=\"part\" PKNAME=\"\" SIZE=\"1G\" MAJ:MIN=\"8:1\"\n\
                     NAME=\"b\" KNAME=\"b\" TYPE=\"lvm\" PKNAME=\"a\" SIZE=\"1G\" MAJ:MIN=\"253:0\"\n\
                     NAME=\"c\" KNAME=\"c\" TYPE=\"crypt\" PKNAME=\"b\" SIZE=\"1G\" MAJ:MIN=\"253:1\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        lsblk::BlockGraph::scan(&runner, &FakeFs::new())
    }

    /// Block graph `d -> a -> b -> c` (disk -> part -> lvm -> crypt).
    fn disk_chain_graph() -> lsblk::BlockGraph {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|arg| arg.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"d\" KNAME=\"d\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"2T\" MAJ:MIN=\"8:0\"\n\
                     NAME=\"a\" KNAME=\"a\" TYPE=\"part\" PKNAME=\"d\" SIZE=\"2T\" MAJ:MIN=\"8:1\"\n\
                     NAME=\"b\" KNAME=\"b\" TYPE=\"lvm\" PKNAME=\"a\" SIZE=\"1T\" MAJ:MIN=\"253:0\"\n\
                     NAME=\"c\" KNAME=\"c\" TYPE=\"crypt\" PKNAME=\"b\" SIZE=\"1T\" MAJ:MIN=\"253:1\"\n",
                )
            } else {
                CommandOutput::ok("")
            }
        });
        lsblk::BlockGraph::scan(&runner, &FakeFs::new())
    }

    #[test]
    fn prefix_mount_stacks_prepends_the_container_path() {
        let graph = chain_graph();
        let mut mounts = vec![mount(&["b", "c"])];
        prefix_mount_stacks(&graph, Some("253:0"), Some("8:1"), &mut mounts);
        assert_eq!(mounts[0].stack, ["a", "b", "c"]);
        let kinds: Vec<crate::model::StackKind> =
            mounts[0].stack_nodes.iter().map(|node| node.kind).collect();
        assert_eq!(kinds, [crate::model::StackKind::Partition]);
    }

    #[test]
    fn prefix_mount_stacks_walks_up_to_the_disk() {
        let graph = disk_chain_graph();
        let mut mounts = vec![mount(&["c"])];
        mounts[0].stack_nodes = vec![crate::model::StackNode {
            name: "c".into(),
            kind: crate::model::StackKind::Crypt,
            size: Some("1T".into()),
        }];
        prefix_mount_stacks(&graph, Some("253:1"), Some("8:1"), &mut mounts);
        assert_eq!(mounts[0].stack, ["d", "a", "b", "c"]);
        let kinds: Vec<crate::model::StackKind> =
            mounts[0].stack_nodes.iter().map(|node| node.kind).collect();
        assert_eq!(
            kinds,
            [
                crate::model::StackKind::Disk,
                crate::model::StackKind::Partition,
                crate::model::StackKind::Lvm,
                crate::model::StackKind::Crypt
            ]
        );
    }

    #[test]
    fn prefix_mount_stacks_is_a_noop_without_a_distinct_container() {
        let graph = chain_graph();
        for container in [None, Some("253:0")] {
            let mut mounts = vec![mount(&["b", "c"])];
            prefix_mount_stacks(&graph, Some("253:0"), container, &mut mounts);
            assert_eq!(mounts[0].stack, ["b", "c"], "container {container:?}");
        }
    }

    #[test]
    fn container_stack_nodes_walks_from_the_disk_to_the_container() {
        let graph = disk_chain_graph();
        let container = graph.devno_by_name("b").unwrap();
        let stack = container_stack_nodes(&graph, &container);
        let names: Vec<&str> = stack.iter().map(|node| node.name.as_str()).collect();
        assert_eq!(names, ["d", "a", "b"]);
        let kinds: Vec<crate::model::StackKind> = stack.iter().map(|node| node.kind).collect();
        assert_eq!(
            kinds,
            [
                crate::model::StackKind::Disk,
                crate::model::StackKind::Partition,
                crate::model::StackKind::Lvm
            ]
        );
    }

    #[test]
    fn topmost_linear_ancestor_stops_at_multi_parent_md() {
        let runner = MockRunner::new();
        runner.on("lsblk", |args, _| {
            if args.iter().any(|a| a.contains("MAJ:MIN")) {
                CommandOutput::ok(
                    "NAME=\"sda\" KNAME=\"sda\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"8:0\"\n\
NAME=\"sda2\" KNAME=\"sda2\" TYPE=\"part\" PKNAME=\"sda\" SIZE=\"50G\" MAJ:MIN=\"8:2\"\n\
NAME=\"sdb\" KNAME=\"sdb\" TYPE=\"disk\" PKNAME=\"\" SIZE=\"50G\" MAJ:MIN=\"8:16\"\n\
NAME=\"sdb2\" KNAME=\"sdb2\" TYPE=\"part\" PKNAME=\"sdb\" SIZE=\"50G\" MAJ:MIN=\"8:18\"\n\
NAME=\"md0\" KNAME=\"md0\" TYPE=\"raid1\" PKNAME=\"sda2\" SIZE=\"50G\" MAJ:MIN=\"9:0\"\n\
NAME=\"dm-0\" KNAME=\"dm-0\" TYPE=\"crypt\" PKNAME=\"md0\" SIZE=\"50G\" MAJ:MIN=\"253:0\"\n",
                )
            } else if args.iter().any(|a| a == "-s") {
                let dev = args.last().map(String::as_str).unwrap_or("");
                if dev == "/dev/md0" {
                    CommandOutput::ok(
                        "NAME=\"md0\" PKNAME=\"dm-0\"\n\
NAME=\"sda2\" PKNAME=\"md0\"\n\
NAME=\"sdb2\" PKNAME=\"md0\"\n\
NAME=\"sda\" PKNAME=\"sda2\"\n\
NAME=\"sdb\" PKNAME=\"sdb2\"\n",
                    )
                } else {
                    CommandOutput::ok("")
                }
            } else {
                CommandOutput::ok("")
            }
        });
        let mut graph = lsblk::BlockGraph::scan(&runner, &FakeFs::new());
        let leaf = graph.devno_by_name("dm-0").unwrap();
        graph.connect_unparented_ancestors_fallback(&runner, &leaf);
        let md = graph.devno_by_name("md0").unwrap();
        assert_eq!(topmost_linear_ancestor(&graph, &leaf), md);
    }
}
