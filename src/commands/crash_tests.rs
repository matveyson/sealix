//! Crash injection for `reveal`/`seal` ordering (design §7): a crash at any
//! durability step never loses a ciphertext, and rerunning the command
//! converges to the same diff-free result.

use crate::{
    cache::{Cache, Loaded},
    commands::{
        init, reveal, seal,
        testing::{PASS, Sandbox, ok},
    },
    prompt::Scripted,
    storage::{crash_after, crashed},
};

const FILES: [&str; 3] = [".env", ".env.local", "certs/tls.pem"];

fn sealed_project() -> (Sandbox, Vec<String>) {
    let sb = Sandbox::new();
    sb.write(".env", "A=1\nB=\"two\"\n");
    sb.write(".env.local", "C=3\n");
    sb.write("certs/tls.pem", "-----BEGIN-----\n");
    ok(init::run(
        &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS, "y"])),
    ));
    let sealed = FILES.iter().map(|f| sb.read(f)).collect();
    (sb, sealed)
}

/// Envelopes in the sealed snapshot.
fn envelopes(sealed: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for text in sealed {
        if text.starts_with("SLXFILE[") {
            out.push(text.clone());
            continue;
        }
        for line in text.lines() {
            if let Some((_, v)) = line.split_once('=') {
                out.push(v.to_string());
            }
        }
    }
    out
}

/// Invariant: every original ciphertext is in its file or in the cache.
fn assert_no_ciphertext_lost(sb: &Sandbox, sealed: &[String], step: usize) {
    let mut io = Scripted::detached();
    let ctx = sb.ctx(&mut io);
    let project = ctx.project().unwrap();
    let cached: Vec<String> = match Cache::load(&ctx.project_state(&project).unwrap()).unwrap() {
        Loaded::Valid(c) => c
            .entries()
            .iter()
            .map(|e| String::from_utf8(e.ciphertext.clone()).unwrap())
            .collect(),
        Loaded::Missing => vec![],
        Loaded::Corrupt => panic!("step {step}: corrupt cache"),
    };
    let current: String = FILES.iter().map(|f| sb.read(f)).collect();
    for ct in envelopes(sealed) {
        assert!(
            current.contains(&ct) || cached.contains(&ct),
            "step {step}: ciphertext lost"
        );
    }
}

fn assert_files(sb: &Sandbox, expected: &[String], step: usize) {
    for (f, want) in FILES.iter().zip(expected) {
        assert_eq!(&sb.read(f), want, "step {step}: {f}");
    }
}

#[test]
fn crash_during_reveal() {
    for step in 0.. {
        let (sb, sealed) = sealed_project();
        crash_after(Some(step));
        let result = reveal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]);
        crash_after(None);
        if !crashed() {
            ok(result);
            assert!(step > 3, "too few durability steps exercised");
            break;
        }
        assert_no_ciphertext_lost(&sb, &sealed, step);
        // Recovery: reveal again, then a keyless seal gives back identical bytes.
        ok(reveal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]));
        assert_eq!(sb.read(".env"), "A=1\nB=\"two\"\n", "step {step}");
        ok(seal::run(&mut sb.ctx(&mut Scripted::detached()), &[]));
        assert_files(&sb, &sealed, step);
    }
}

#[test]
fn crash_during_seal() {
    for step in 0.. {
        let (sb, sealed) = sealed_project();
        ok(reveal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]));
        crash_after(Some(step));
        let result = seal::run(&mut sb.ctx(&mut Scripted::detached()), &[]);
        crash_after(None);
        if !crashed() {
            ok(result);
            assert_files(&sb, &sealed, step);
            assert!(step > 3, "too few durability steps exercised");
            break;
        }
        assert_no_ciphertext_lost(&sb, &sealed, step);
        // Recovery: seal again without a key; still no diff.
        ok(seal::run(&mut sb.ctx(&mut Scripted::detached()), &[]));
        assert_files(&sb, &sealed, step);
    }
}

#[test]
fn crash_during_seal_with_a_changed_value() {
    for step in 0.. {
        let (sb, sealed) = sealed_project();
        ok(reveal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]));
        sb.write(".env", "A=1\nB=\"changed\"\n");
        crash_after(Some(step));
        // A crash after the files are sealed (cache cleanup) is only a warning.
        let _ = seal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]);
        crash_after(None);
        let done = !crashed();
        if !done {
            ok(seal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]));
        }
        // Unchanged values keep their ciphertext; only B differs.
        let a_line = sealed[0].lines().next().unwrap();
        let env = sb.read(".env");
        assert!(
            env.starts_with(&format!("{a_line}\nB=SLX[v1:str:")),
            "step {step}"
        );
        assert_ne!(env, sealed[0]);
        assert_eq!(sb.read(".env.local"), sealed[1], "step {step}");
        assert_eq!(sb.read("certs/tls.pem"), sealed[2], "step {step}");
        if done {
            break;
        }
    }
}

mod rotation {
    use super::*;
    use crate::{
        commands::{passwd, status},
        config::{CONFIG_NAME, Project},
        crypto::envelope,
    };

    const NEW: &str = "a different passphrase";

    /// Every managed file decrypts with the key behind `pass`.
    fn assert_consistent(sb: &Sandbox, pass: &str, step: usize) {
        let p = Project::load(sb.root.path()).unwrap();
        let key = p
            .key
            .unwrap_key(pass.as_bytes())
            .unwrap_or_else(|_| panic!("step {step}: config key does not open with {pass:?}"));
        for line in sb.read(".env").lines().chain(sb.read(".env.local").lines()) {
            let (_, v) = line.split_once('=').unwrap();
            assert!(
                envelope::open_value(&key.value_key(), v.as_bytes()).is_ok(),
                "step {step}"
            );
        }
        let pem = sb.read("certs/tls.pem");
        assert!(
            envelope::open_file(&key.file_key(), pem.as_bytes()).is_ok(),
            "step {step}"
        );
    }

    #[test]
    fn crash_during_rotation_recovers_without_passphrase() {
        for step in 0.. {
            let (sb, _) = sealed_project();
            crash_after(Some(step));
            let result = passwd::run(&mut sb.ctx(&mut Scripted::new(&[PASS, NEW, NEW])), false);
            crash_after(None);
            if !crashed() {
                ok(result);
                assert_consistent(&sb, NEW, step);
                assert!(step > 4, "too few durability steps exercised");
                break;
            }
            let p = Project::load(sb.root.path()).unwrap();
            let journal_written = {
                let mut io = Scripted::detached();
                sb.ctx(&mut io).project_state(&p).is_err()
            };
            if !journal_written {
                // Crashed before the journal: nothing changed.
                assert_consistent(&sb, PASS, step);
                continue;
            }
            // Other commands refuse until the rotation is finished.
            assert!(seal::run(&mut sb.ctx(&mut Scripted::detached()), &[]).is_err());
            assert!(status::run(&mut sb.ctx(&mut Scripted::detached()), &[]).is_err());
            // Resume: no passphrase, no terminal.
            ok(passwd::run(&mut sb.ctx(&mut Scripted::detached()), false));
            assert_consistent(&sb, NEW, step);
            ok(seal::run(&mut sb.ctx(&mut Scripted::detached()), &[]));
        }
    }

    #[test]
    fn concurrent_edit_during_recovery_is_a_conflict() {
        // The first crash point after which the journal exists.
        let (sb, sealed) = (0..)
            .find_map(|step| {
                let (sb, sealed) = sealed_project();
                crash_after(Some(step));
                let _ = passwd::run(&mut sb.ctx(&mut Scripted::new(&[PASS, NEW, NEW])), false);
                crash_after(None);
                let p = Project::load(sb.root.path()).unwrap();
                let mut io = Scripted::detached();
                let pending = sb.ctx(&mut io).project_state(&p).is_err();
                pending.then_some((sb, sealed))
            })
            .unwrap();
        assert_eq!(sb.read(".env"), sealed[0], "no file replaced yet");
        sb.write(".env", "A=edited\n");
        let err = passwd::run(&mut sb.ctx(&mut Scripted::detached()), false).unwrap_err();
        assert!(err.to_string().contains("conflict"), "{err}");
        // The old config is still in place: nothing published the new key.
        assert!(
            sb.read(CONFIG_NAME)
                .contains(&Project::load(sb.root.path()).unwrap().config.key)
        );
        assert_consistent_old(&sb);
    }

    fn assert_consistent_old(sb: &Sandbox) {
        let p = Project::load(sb.root.path()).unwrap();
        let key = p.key.unwrap_key(PASS.as_bytes()).unwrap();
        let pem = sb.read("certs/tls.pem");
        assert!(envelope::open_file(&key.file_key(), pem.as_bytes()).is_ok());
    }
}
