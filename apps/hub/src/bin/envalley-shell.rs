use std::{
    env,
    ffi::OsString,
    io::ErrorKind,
    os::unix::{ffi::OsStrExt, process::CommandExt},
    process::{Command, ExitCode},
};

const SHELL_PATH: &[u8] = b"/usr/libexec/envalley-shell";
const READER_PATH: &str = "/usr/libexec/envalley-reader";
const BASH_PATH: &str = "/bin/bash";

#[derive(Debug, PartialEq, Eq)]
enum Dispatch {
    Reader,
    Bash {
        login: bool,
        args: Vec<OsString>,
        rewrite_shell: bool,
    },
}

fn decide_dispatch(args: &[OsString], shell_env: Option<&OsString>) -> Dispatch {
    if args.len() == 3
        && args[1].as_bytes() == b"-c"
        && args[2].as_bytes() == READER_PATH.as_bytes()
    {
        return Dispatch::Reader;
    }
    let login = args
        .first()
        .is_some_and(|arg0| arg0.as_bytes().starts_with(b"-"));
    let rest = if args.len() > 1 {
        args[1..].to_vec()
    } else {
        Vec::new()
    };
    let rewrite_shell = shell_env.is_some_and(|value| value.as_bytes() == SHELL_PATH);
    Dispatch::Bash {
        login,
        args: rest,
        rewrite_shell,
    }
}

fn exit_for(error: &std::io::Error) -> ExitCode {
    if error.kind() == ErrorKind::NotFound {
        ExitCode::from(127)
    } else {
        ExitCode::from(126)
    }
}

fn build_command(dispatch: Dispatch, reader_path: &str, bash_path: &str) -> Command {
    match dispatch {
        Dispatch::Reader => {
            let mut command = Command::new(reader_path);
            command.env_clear();
            command
        }
        Dispatch::Bash {
            login,
            args,
            rewrite_shell,
        } => {
            let mut command = Command::new(bash_path);
            if login {
                command.arg0("-bash");
            }
            if !args.is_empty() {
                command.args(&args);
            }
            if rewrite_shell {
                command.env("SHELL", bash_path);
            }
            command
        }
    }
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| std::process::exit(126)));
    let args: Vec<_> = env::args_os().collect();
    let shell_env = env::var_os("SHELL");
    let dispatch = decide_dispatch(&args, shell_env.as_ref());
    let error = build_command(dispatch, READER_PATH, BASH_PATH).exec();
    exit_for(&error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn os(bytes: &[u8]) -> OsString {
        OsStr::from_bytes(bytes).to_os_string()
    }

    #[test]
    fn exact_reader_invocation_dispatches_directly_and_near_misses_fall_through() {
        let exact = vec![
            os(b"/usr/libexec/envalley-shell"),
            os(b"-c"),
            os(b"/usr/libexec/envalley-reader"),
        ];
        assert_eq!(decide_dispatch(&exact, None), Dispatch::Reader);

        let exact_login_arg0 = vec![
            os(b"-envalley-shell"),
            os(b"-c"),
            os(b"/usr/libexec/envalley-reader"),
        ];
        assert_eq!(decide_dispatch(&exact_login_arg0, None), Dispatch::Reader);

        // Near misses (trailing space, extra arg, wrong flag, non-UTF-8 suffix) must NOT invoke Reader.
        for args in [
            vec![
                os(b"envalley-shell"),
                os(b"-c"),
                os(b"/usr/libexec/envalley-reader "),
            ],
            vec![
                os(b"envalley-shell"),
                os(b"-c"),
                os(b"/usr/libexec/envalley-reader"),
                os(b"extra"),
            ],
            vec![
                os(b"envalley-shell"),
                os(b"-lc"),
                os(b"/usr/libexec/envalley-reader"),
            ],
            vec![
                os(b"envalley-shell"),
                os(b"-c"),
                os(b"/usr/libexec/envalley-reader\xff"),
            ],
        ] {
            assert!(matches!(
                decide_dispatch(&args, None),
                Dispatch::Bash { .. }
            ));
        }
    }

    #[test]
    fn login_mode_shell_rewrite_empty_argv_and_non_utf8_args_are_handled_safely() {
        let shell = os(b"/usr/libexec/envalley-shell");
        let other_shell = os(b"/bin/zsh");

        assert_eq!(
            decide_dispatch(&[os(b"-envalley-shell")], Some(&shell)),
            Dispatch::Bash {
                login: true,
                args: Vec::new(),
                rewrite_shell: true,
            }
        );
        assert_eq!(
            decide_dispatch(
                &[os(b"envalley-shell"), os(b"-c"), os(b"echo \xff\xfe")],
                Some(&other_shell)
            ),
            Dispatch::Bash {
                login: false,
                args: vec![os(b"-c"), os(b"echo \xff\xfe")],
                rewrite_shell: false,
            }
        );
        // Empty argv never panics.
        assert_eq!(
            decide_dispatch(&[], None),
            Dispatch::Bash {
                login: false,
                args: Vec::new(),
                rewrite_shell: false,
            }
        );
    }

    #[test]
    fn exit_for_maps_not_found_to_127_and_other_errors_to_126() {
        assert_eq!(
            exit_for(&std::io::Error::from(ErrorKind::NotFound)),
            ExitCode::from(127)
        );
        assert_eq!(
            exit_for(&std::io::Error::from(ErrorKind::PermissionDenied)),
            ExitCode::from(126)
        );
    }

    #[test]
    fn env_clear_strips_caller_environment_variables_and_ignores_bashrc_and_bash_env() {
        // Re-exec self with poisoned HOME/.bashrc, BASH_ENV, and caller secrets in the
        // inherited process environment so Dispatch::Reader's env_clear() is exercised for real.
        if let Some(marker_path) = env::var_os("ENVALLEY_SHELL_ENV_TEST_MARKER") {
            assert!(env::var_os("BASH_ENV").is_some());
            assert!(env::var_os("ENVALLEY_TEST_SECRET").is_some());
            let out = build_command(Dispatch::Reader, "/usr/bin/env", BASH_PATH)
                .output()
                .unwrap();
            assert!(out.status.success());
            assert!(out.stdout.is_empty());
            assert!(out.stderr.is_empty());
            assert!(!std::path::Path::new(&marker_path).exists());
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let marker = tmp.path().join("pwned");
        let bashrc = tmp.path().join(".bashrc");
        let bash_env = tmp.path().join("bashenv");
        let poison = format!("touch {}\necho POISON\n", marker.display());
        std::fs::write(&bashrc, &poison).unwrap();
        std::fs::write(&bash_env, &poison).unwrap();

        // Positive control: bash actually honors BASH_ENV on non-interactive -c execution.
        let control = build_command(
            Dispatch::Bash {
                login: false,
                args: vec![os(b"-c"), os(b"true")],
                rewrite_shell: false,
            },
            READER_PATH,
            BASH_PATH,
        )
        .env("BASH_ENV", &bash_env)
        .output()
        .unwrap();
        assert!(control.status.success());
        assert!(marker.exists(), "positive control must trigger BASH_ENV");
        std::fs::remove_file(&marker).unwrap();

        // Negative verification: Dispatch::Reader strips inherited HOME, BASH_ENV, and secrets.
        let status = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::env_clear_strips_caller_environment_variables_and_ignores_bashrc_and_bash_env",
                "--nocapture",
            ])
            .env("HOME", tmp.path())
            .env("BASH_ENV", &bash_env)
            .env("ENVALLEY_TEST_SECRET", "do-not-leak")
            .env("ENVALLEY_SHELL_ENV_TEST_MARKER", &marker)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(!marker.exists());
    }

    #[test]
    fn bash_login_fallback_runs_real_bash_with_dash_arg0_and_rewritten_shell() {
        let dispatch = decide_dispatch(
            &[
                os(b"-envalley-shell"),
                os(b"-c"),
                os(b"shopt -q login_shell && printf '%s|%s' \"$0\" \"$SHELL\""),
            ],
            Some(&os(b"/usr/libexec/envalley-shell")),
        );
        assert_eq!(
            dispatch,
            Dispatch::Bash {
                login: true,
                args: vec![
                    os(b"-c"),
                    os(b"shopt -q login_shell && printf '%s|%s' \"$0\" \"$SHELL\""),
                ],
                rewrite_shell: true,
            }
        );
        let out = build_command(dispatch, READER_PATH, BASH_PATH)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "login bash fallback failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "-bash|/bin/bash");
    }
}
