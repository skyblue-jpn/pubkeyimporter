mod accounts;
mod bindings;
mod bitwarden;
mod cli;
mod commands;
mod key_store;
mod paths;
mod secret;
mod ssh_config;

use crate::cli::{Cli, Command};
use crate::paths::AppPaths;
use anyhow::Result;
use clap::Parser;

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let paths = AppPaths::resolve(
        cli.keys_dir,
        cli.managed_config,
        cli.ssh_config,
        cli.bw_bin,
        cli.bw_appdata_dir,
        cli.account,
    )?;

    match cli.command {
        Command::Init(args) => commands::init::run(&paths, &args),
        Command::Account(args) => commands::account::run(&paths, &args),
        Command::Sync(args) => commands::sync::run(&paths, &args),
        Command::List(args) => commands::list::run(&paths, &args),
        Command::Pubkey(args) => commands::pubkey::run(&paths, &args),
        Command::Bind(args) => commands::bind::run(&paths, &args),
        Command::Apply(args) => commands::apply::run_apply(&paths, &args),
        Command::Bindings(args) => commands::apply::run_bindings(&paths, &args),
        Command::Unbind(args) => commands::unbind::run(&paths, &args),
        Command::Hosts(args) => commands::hosts::run(&paths, &args),
        Command::CheckHost(args) => commands::check_host::run(&paths, &args),
        Command::AgentLoad(args) => commands::agent_load::run(&paths, &args),
        Command::ExportPrivate(args) => commands::export_private::run(&paths, &args),
        Command::PurgePrivate(args) => commands::purge_private::run(&paths, &args),
        Command::Doctor => commands::doctor::run(&paths),
        Command::Completions(args) => commands::completions::run(&args),
    }
}
