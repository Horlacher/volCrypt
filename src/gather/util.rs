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
    let mut prefix = graph.path_display_names(container_devno, mapper_devno);
    if prefix.last().is_some_and(|last| {
        graph
            .node_by_devno(mapper_devno)
            .is_some_and(|n| &n.display == last)
    }) {
        prefix.pop();
    }
    if prefix.is_empty() {
        return;
    }
    for mount in mounts {
        let mut stack = prefix.clone();
        stack.extend(mount.stack.clone());
        mount.stack = stack;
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

    #[test]
    fn prefix_mount_stacks_prepends_the_container_path() {
        let graph = chain_graph();
        let mut mounts = vec![mount(&["b", "c"])];
        prefix_mount_stacks(&graph, Some("253:0"), Some("8:1"), &mut mounts);
        assert_eq!(mounts[0].stack, ["a", "b", "c"]);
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
}
