//! Execution and JSON rendering for CLI commands.

use anyhow::{bail, Result};

use crate::actions::{self, CommandPlan};
use crate::backend::{CommandOutput, CommandRunner};
use crate::render::table::{sanitize_controls, sanitize_text_block};

pub(super) fn plan_value(
    plan: &CommandPlan,
    dry_run: bool,
    output: Option<&CommandOutput>,
) -> serde_json::Value {
    serde_json::json!({
        "program": plan.program,
        "args": plan.args,
        "command": plan.shell_line(),
        "note": plan.note,
        "dry_run": dry_run,
        "executed": output.is_some(),
        "success": output.map(|output| output.success),
        "stdout": output.map(|output| output.stdout.trim()),
        "stderr": output.map(|output| output.stderr.trim()),
    })
}

pub(super) fn execute_or_preview(
    runner: &dyn CommandRunner,
    plan: &CommandPlan,
    dry_run: bool,
    json: bool,
) -> Result<()> {
    if let Some(note) = &plan.note {
        if !json {
            let note = sanitize_text_block(note);
            for line in note.lines() {
                eprintln!("{line}");
            }
        }
    }
    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&plan_value(plan, true, None))?
            );
        } else {
            println!("{}", sanitize_controls(&plan.shell_line()));
        }
        return Ok(());
    }
    let output = plan.run(runner);
    if json {
        if !output.success {
            bail!("command failed with status {:?}", output.code);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&plan_value(plan, false, Some(&output)))?
        );
        return Ok(());
    }
    println!("{}", sanitize_controls(&plan.shell_line()));
    print_output(&output)
}

/// Execute a long-running plan while printing its output lines to stderr.
///
/// `--dry-run` and `--json` stay buffered: the JSON contract carries the
/// final captured output, not the progress stream.
pub(super) fn execute_streaming_or_preview(
    runner: &dyn CommandRunner,
    plan: &CommandPlan,
    dry_run: bool,
    json: bool,
) -> Result<()> {
    if dry_run || json {
        return execute_or_preview(runner, plan, dry_run, json);
    }
    if let Some(note) = &plan.note {
        for line in sanitize_text_block(note).lines() {
            eprintln!("{line}");
        }
    }
    eprintln!("{}", sanitize_controls(&plan.shell_line()));
    let mut last = String::new();
    let output = plan.run_streaming(runner, &mut |line| {
        let line = sanitize_controls(line);
        if line.trim().is_empty() || line == last {
            return;
        }
        eprintln!("{line}");
        last = line;
    });
    if !output.success {
        bail!("command failed with status {:?}", output.code);
    }
    Ok(())
}

pub(super) fn steps_value(
    steps: &[actions::PlanStep],
    dry_run: bool,
    results: Option<&[(String, CommandOutput)]>,
) -> serde_json::Value {
    let steps: Vec<serde_json::Value> = steps
        .iter()
        .enumerate()
        .map(|(index, step)| {
            let output = results
                .and_then(|results| results.get(index))
                .map(|(_, output)| output);
            serde_json::json!({
                "label": step.label,
                "program": step.plan.program,
                "args": step.plan.args,
                "command": step.plan.shell_line(),
                "dry_run": dry_run,
                "executed": output.is_some(),
                "success": output.map(|output| output.success),
                "stdout": output.map(|output| output.stdout.trim()),
                "stderr": output.map(|output| output.stderr.trim()),
            })
        })
        .collect();
    serde_json::json!({ "steps": steps })
}

pub(super) fn execute_steps_or_preview(
    runner: &dyn CommandRunner,
    steps: &[actions::PlanStep],
    dry_run: bool,
    json: bool,
) -> Result<()> {
    if dry_run {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&steps_value(steps, true, None))?
            );
        } else {
            for step in steps {
                println!("# {}", sanitize_controls(&step.label));
                println!("{}", sanitize_controls(&step.plan.shell_line()));
            }
        }
        return Ok(());
    }
    let mut results: Vec<(String, CommandOutput)> = Vec::new();
    for step in steps {
        if !json {
            println!("{}", sanitize_controls(&step.plan.shell_line()));
        }
        let output = step.plan.run(runner);
        let ok = output.success;
        if !json {
            if !output.stdout.trim().is_empty() {
                print!("{}", sanitize_text_block(&output.stdout));
            }
            if !output.stderr.trim().is_empty() {
                eprint!("{}", sanitize_text_block(&output.stderr));
            }
        }
        let stderr = output.stderr.trim().to_string();
        let code = output.code;
        let failed_label = step.label.clone();
        results.push((step.label.clone(), output));
        if !ok {
            let completed: Vec<String> = results
                .iter()
                .filter(|(label, output)| output.success && label != &failed_label)
                .map(|(label, _)| label.clone())
                .collect();
            let mut msg = if stderr.is_empty() {
                format!("step '{failed_label}' failed (status {code:?})")
            } else {
                format!("step '{failed_label}' failed (status {code:?}): {stderr}")
            };
            if !completed.is_empty() {
                msg.push_str(&format!(
                    "\ncompleted steps before failure: {}",
                    completed.join(", ")
                ));
                msg.push_str(
                    "\nwarning: earlier steps may have changed the device; inspect before retrying",
                );
            }
            bail!("{msg}");
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&steps_value(steps, false, Some(&results)))?
        );
    }
    Ok(())
}

pub(super) fn print_output(output: &CommandOutput) -> Result<()> {
    if !output.stdout.trim().is_empty() {
        print!("{}", sanitize_text_block(&output.stdout));
    }
    if !output.stderr.trim().is_empty() {
        eprint!("{}", sanitize_text_block(&output.stderr));
    }
    if !output.success {
        bail!("command failed with status {:?}", output.code);
    }
    Ok(())
}
