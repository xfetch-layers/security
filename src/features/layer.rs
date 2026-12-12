use std::io::{self, Read};

use xfetch_layer_api::{
    LayerDescription, LayerOperation, LayerRequest, LayerResponse, parse_layer_request,
    write_layer_description, write_layer_response,
};

use super::{registry, terminal};

const MAX_REQUEST_BYTES: u64 = 128 * 1024;
const DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");

pub(crate) fn run() {
    if let Err(error) = run_layer() {
        let response = failure(1, error);
        if write_layer_response(&response).is_err() {
            eprintln!("{}", response.stderr);
            std::process::exit(1);
        }
    }
}

fn run_layer() -> Result<(), String> {
    let mut input = String::new();
    io::stdin()
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_string(&mut input)
        .map_err(|error| format!("cannot read layer request: {error}"))?;
    if input.len() as u64 > MAX_REQUEST_BYTES {
        return Err("layer request exceeds 128 KiB".to_owned());
    }
    let request = parse_layer_request(&input)?;
    match request.operation {
        LayerOperation::Describe => write_layer_description(&describe()),
        LayerOperation::Command => write_layer_response(&command(&request)),
        LayerOperation::PreFetch | LayerOperation::PostRender => {
            write_layer_response(&LayerResponse::default())
        }
    }
}

fn command(request: &LayerRequest) -> LayerResponse {
    let argv = if request.argv.is_empty() {
        &["--help".to_string()][..]
    } else {
        &request.argv
    };
    let mut command = clap::Command::new("xfetch security")
        .about(DESCRIPTION)
        .disable_help_subcommand(true);
    for feature in registry::features() {
        command = command.subcommand(feature.command());
    }
    let matches = match command.try_get_matches_from(
        std::iter::once("xfetch security").chain(argv.iter().map(String::as_str)),
    ) {
        Ok(matches) => matches,
        Err(error) if !error.use_stderr() => return LayerResponse::text(error.to_string()),
        // Clap can echo arguments in its multiline usage message.
        Err(_) if argv.iter().any(|arg| arg.contains(terminal::needs_escape)) => {
            return failure(
                2,
                "invalid arguments; see xfetch security --help".to_owned(),
            );
        }
        Err(error) => {
            return LayerResponse {
                exit_code: 2,
                stderr: error.to_string(),
                ..LayerResponse::default()
            };
        }
    };
    let Some((name, matches)) = matches.subcommand() else {
        return failure(2, "missing feature".to_owned());
    };
    let Some(feature) = registry::find(name) else {
        return failure(2, format!("unknown feature '{name}'"));
    };
    match feature.run(matches, request) {
        Ok(output) => LayerResponse::text(output),
        Err(error) => failure(1, error),
    }
}

fn failure(exit_code: i32, stderr: String) -> LayerResponse {
    LayerResponse {
        exit_code,
        stderr: terminal::field(&stderr).into_owned(),
        ..LayerResponse::default()
    }
}

fn describe() -> LayerDescription {
    let mut description = LayerDescription::new("security", env!("CARGO_PKG_VERSION"), DESCRIPTION);
    description.usage = "xfetch security <feature> [options]".to_string();
    description.commands = registry::features()
        .iter()
        .map(|feature| feature.describe())
        .collect();
    description
}
