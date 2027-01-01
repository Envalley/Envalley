use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::{JoinSet, yield_now},
    time::{Instant, advance, sleep},
};

use crate::{
    access::clock::{Clock, Time},
    sites::{
        collector::poll,
        engine::Failure,
        observation::{Info, Point, Sample, Slot, State},
        profile::{Dns, Endpoint, Profile, fingerprint},
    },
};

fn at(ms: u64) -> Time {
    Time {
        boot: Duration::from_millis(ms),
        utc: 1_800_000_000 + (ms / 1000) as i64,
    }
}

fn point(ms: u64, usage: u64) -> Point {
    Point {
        received: at(ms),
        measured: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
            + Duration::from_millis(ms),
        usage,
    }
}

fn sample(ms: u64, usage: u64) -> Sample {
    Sample {
        info: Info::parse(
            br#"{"ID":"test-engine","OSType":"linux","NCPU":2}"#,
            fingerprint("test-engine").unwrap(),
            true,
        )
        .unwrap(),
        received: at(ms),
        point: Some(point(ms, usage)),
    }
}

#[test]
fn cpu_uses_source_intervals_integer_deltas_and_only_authorized_linux_points() {
    let high = u64::MAX - 30_000_000_000;
    for (delta, expected) in [(0, 0.0), (7_500_000_000, 50.0), (30_000_000_000, 200.0)] {
        let slot = Slot::default();
        let clock = Clock::default();
        slot.start().finish(Ok(sample(0, high)), at(100));
        assert!(slot.read(&clock).0.snapshot.unwrap().cpu.is_none());
        let mut next = sample(15_000, high + delta);
        next.point.as_mut().unwrap().received = at(16_700);
        slot.start().finish(Ok(next), at(16_701));
        let cpu = slot.read(&clock).0.snapshot.unwrap().cpu.unwrap();
        assert_eq!((cpu.interval_ms, cpu.percent), (15000.0, expected));
        assert_eq!(cpu.received.boot, at(16_700).boot);
        assert_eq!(cpu.measured, point(15_000, 0).measured);
    }
    for (end, usage) in [(0, 15), (10, 15), (45_010, 15), (16, 9)] {
        let slot = Slot::default();
        slot.start().finish(Ok(sample(10, 10)), at(10));
        slot.start().finish(Ok(sample(end, usage)), at(end));
        assert!(
            slot.read(&Clock::default())
                .0
                .snapshot
                .unwrap()
                .cpu
                .is_none()
        );
    }
    let body = r#"{"id":"expected","read":"2026-03-01T04:05:06.123456789Z","os_type":"linux","cpu_stats":{"cpu_usage":{"total_usage":150000000}}}"#;
    let parse = |v: &str| Point::parse(v.as_bytes(), "expected", at(0));
    assert_eq!(parse(body).unwrap().measured.nanosecond(), 123456789);
    for invalid in [
        body.replace("expected", "neighbor"),
        body.replace("linux", "windows"),
        body.replace(r#""os_type":"linux","#, ""),
        body.replace("150000000", "1.5"),
        body.replace("150000000", "-1"),
        body.replace("2026", "0001"),
        body.replace("read", "preread"),
        body.replace(r#"{"total_usage":150000000}"#, "[150000000]"),
        r#"["expected","linux","2026-03-01T04:05:06Z",{"cpu_usage":{"total_usage":150000000}}]"#
            .into(),
    ] {
        assert!(parse(&invalid).is_none());
    }
    assert!(
        Info::parse(
            br#"["test-engine","linux"]"#,
            fingerprint("test-engine").unwrap(),
            true
        )
        .is_none()
    );
}

#[test]
fn old_stats_cannot_start_a_new_interval_or_refresh_a_measurement() {
    let slot = Slot::default();
    let clock = Clock::default();
    let mut tick = 0;
    let mut record = |source, usage| {
        let mut next = sample(tick, usage);
        next.point.as_mut().unwrap().measured = point(source, 0).measured;
        slot.start().finish(Ok(next), at(tick));
        tick += 15_000;
        slot.read(&clock)
            .0
            .snapshot
            .unwrap()
            .cpu
            .map(|cpu| cpu.percent)
    };
    assert_eq!(record(30_000, 3_000_000_000), None);
    assert_eq!(record(45_000, 18_000_000_000), Some(100.0));
    for (time, usage) in [
        (0, 0),
        (15_000, 1_500_000_000),
        (30_000, 3_000_000_000),
        (45_000, 18_000_000_000),
        (60_000, 20_000_000_000),
    ] {
        assert_eq!(record(time, usage), None);
    }
    assert_eq!(record(75_000, 35_000_000_000), Some(100.0));
}

#[test]
fn freshness_failure_recovery_and_late_results_follow_the_slot_not_calendar_time() {
    let slot = Slot::default();
    let clock = Clock::default();
    let last = || slot.read(&clock).0;
    assert_eq!(last().state(at(0)), State::Pending);
    let late = slot.start();
    slot.start().finish(Ok(sample(0, 100)), at(0));
    late.finish(Err(Failure::Offline), at(1));
    let mut before = at(44_999);
    before.utc -= 86_400;
    assert_eq!(last().state(before), State::Online);
    assert_eq!(last().state(at(45_000)), State::Stale);
    let late = slot.start();
    slot.start().finish(Err(Failure::Offline), at(5_000));
    late.finish(Ok(sample(5_001, 400)), at(5_001));
    assert_eq!(last().sequence, 4);
    assert_eq!(last().state(at(5_001)), State::Offline);
    assert_eq!(last().state(at(45_000)), State::Offline);
    let old = last().snapshot.unwrap();
    assert_eq!(old.sequence, 2);
    assert_eq!(old.received.boot, Duration::ZERO);
    let late = slot.start();
    slot.start().finish(Ok(sample(15_000, 1000)), at(15_000));
    assert!(last().snapshot.unwrap().cpu.is_none());
    late.finish(Ok(sample(16_000, 2000)), at(16_000));
    slot.start().finish(Ok(sample(30_000, 1000)), at(30_000));
    assert_eq!(last().snapshot.unwrap().cpu.unwrap().percent, 0.0);
    slot.start().finish(Err(Failure::Unverified), at(31_000));
    assert_eq!(last().state(at(31_000)), State::Unverified);
    assert_eq!(last().snapshot.unwrap().sequence, 7);
    let restarted = Slot::default();
    assert!(restarted.read(&clock).0.snapshot.is_none());
    let mut partial = sample(32_000, 2000);
    partial.point = None;
    partial.info = Info::parse(
        br#"{"ID":"test-engine","NCPU":-1,"CpuCfsPeriod":"yes","CpuCfsQuota":false,"MemTotal":9007199254740992}"#,
        fingerprint("test-engine").unwrap(),
        false,
    )
    .unwrap();
    slot.start().finish(Ok(partial), at(32_000));
    let fresh = last().snapshot.unwrap();
    assert_eq!(last().state(at(32_000)), State::Online);
    assert!(
        fresh.cpu.is_none() && fresh.info.cpu_total.is_none() && fresh.info.memory_total.is_none()
    );
    assert_eq!(fresh.info.capabilities.cpu_period, None);
    assert_eq!(fresh.info.capabilities.cpu_quota, Some(false));

    // Nested arrays/objects in optional fields stream-drain as None without breaking
    // valid sibling fields, while escaped strings still decode and invalid JSON fails.
    let expected = fingerprint("test-engine").unwrap();
    let deep_arr = format!("{}{}{}", "[".repeat(60), "0", "]".repeat(60));
    let nested_payload = format!(
        r#"{{"ID":"test-engine","OSType":"lin\u0075x","Architecture":"x86\u005f64","CpuCfsPeriod":{deep_arr},"CpuCfsQuota":{{"nested":[1,2,3]}},"MemoryLimit":true,"NCPU":[{deep_arr},{deep_arr}],"MemTotal":2147483648}}"#
    );
    let parsed = Info::parse(nested_payload.as_bytes(), expected, true).unwrap();
    assert_eq!(parsed.capabilities.os, Some("linux"));
    assert_eq!(parsed.capabilities.architecture, Some("amd64"));
    assert_eq!(parsed.capabilities.cpu_period, None);
    assert_eq!(parsed.capabilities.cpu_quota, None);
    assert_eq!(parsed.capabilities.memory_limit, Some(true));
    assert_eq!(parsed.cpu_total, None);
    assert_eq!(parsed.memory_total, Some(2_147_483_648));

    // Malformed syntax inside an ignored optional field fails closed, while deep
    // nesting streams through IgnoredAny in O(1) stack/heap without failing valid fields.
    let broken = br#"{"ID":"test-engine","NCPU":[1,invalid]}"#;
    assert!(Info::parse(broken, expected, true).is_none());
    let deep = format!(
        r#"{{"ID":"test-engine","NCPU":{}0{},"MemTotal":2147483648}}"#,
        "[".repeat(5_000),
        "]".repeat(5_000)
    );
    let parsed_deep = Info::parse(deep.as_bytes(), expected, true).unwrap();
    assert_eq!(parsed_deep.cpu_total, None);
    assert_eq!(parsed_deep.memory_total, Some(2_147_483_648));
}

fn unix(path: &str, container: Option<String>) -> Profile {
    Profile {
        endpoint: Endpoint::Unix(path.to_owned()),
        expected: fingerprint("test-engine").unwrap(),
        guest_route: true,
        container,
    }
}

async fn request(connection: &mut UnixStream, path: &str) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(connection.read_u8().await.unwrap());
    }
    assert!(request.starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
}

async fn reply(connection: &mut UnixStream, status: &str, body: impl AsRef<[u8]>) {
    let body = body.as_ref();
    connection
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    connection.write_all(body).await.unwrap();
}

const INFO: &str = r#"{"ID":"test-engine","OSType":"linux","Architecture":"x86_64"}"#;

#[tokio::test]
async fn stats_never_reconnect_or_precede_a_verified_linux_info() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    let id = "b".repeat(64);
    let profile = unix(socket.to_str().unwrap(), Some(id.clone()));
    let clock = Clock::default();
    for mode in [
        "wrong", "windows", "closed", "missing", "invalid", "utf8", "ok",
    ] {
        let server = async {
            let (mut connection, _) = listener.accept().await.unwrap();
            request(&mut connection, "/v1.53/info").await;
            let info = match mode {
                "wrong" => INFO.replace("test-engine", "other"),
                "windows" => INFO.replace("linux", "windows"),
                _ => INFO.into(),
            };
            reply(&mut connection, "200 OK", &info).await;
            match mode {
                "wrong" | "windows" => assert_eq!(connection.read(&mut [0]).await.unwrap(), 0),
                "closed" => (),
                _ => {
                    request(
                        &mut connection,
                        &format!("/v1.53/containers/{id}/stats?stream=false&one-shot=true"),
                    )
                    .await;
                    let stats = serde_json::json!({"id":id,"read":"2026-05-01T05:30:00Z",
                        "os_type":if mode=="invalid" {"windows"} else {"linux"},
                        "cpu_stats":{"cpu_usage":{"total_usage":150_000_000}}});
                    let mut body = stats.to_string().into_bytes();
                    if mode == "utf8" {
                        body.pop();
                        body.extend_from_slice(b",\"name\":\"\xff\"}");
                    }
                    reply(
                        &mut connection,
                        if mode == "missing" {
                            "404 Missing"
                        } else {
                            "200 OK"
                        },
                        body,
                    )
                    .await;
                }
            }
        };
        let dns = Dns::default();
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(profile.observe(&clock, &dns), server)
        })
        .await
        .unwrap();
        if mode == "wrong" {
            assert_eq!(result.err(), Some(Failure::Unverified));
        } else {
            assert_eq!(result.unwrap().point.is_some(), mode == "ok");
        }
    }
}

async fn until(mut condition: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while !condition() {
        assert!(
            std::time::Instant::now() < deadline,
            "no progress at fixed time"
        );
        yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_missed_poll_breaks_the_cpu_pair_until_the_next_reading() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    let id = "a".repeat(64);
    let profile = unix(socket.to_str().unwrap(), Some(id.clone()));
    let slot = Arc::new(Slot::default());
    let time = Arc::new(Mutex::new(at(0)));
    let clock = Clock {
        controlled: Some(time.clone()),
    };
    let dns = Arc::new(Dns::default());
    let task = tokio::spawn(poll(
        slot.clone(),
        Some(profile),
        dns.clone(),
        clock.clone(),
    ));
    let serve = async {
        for (sec, usage) in [
            (10u64, 10),
            (31, 31),
            (45, 45),
            (40, 40),
            (90, 90),
            (105, 105),
            (140, 140),
        ] {
            let (mut connection, _) = listener.accept().await.unwrap();
            request(&mut connection, "/v1.53/info").await;
            reply(&mut connection, "200 OK", INFO).await;
            request(
                &mut connection,
                &format!("/v1.53/containers/{id}/stats?stream=false&one-shot=true"),
            )
            .await;
            let read = format!("2026-05-01T05:{:02}:{:02}Z", 30 + sec / 60, sec % 60);
            let stats = serde_json::json!({"id":id,"read":read,
                "os_type":"linux","cpu_stats":{"cpu_usage":{"total_usage":usage * 1_000_000_000u64}}});
            reply(&mut connection, "200 OK", stats.to_string()).await;
        }
    };
    let check = async {
        for (sequence, ms, delta, expected) in [
            (1, 0, 0, None),
            // 31s pause skips a tick: breaks pair even with fresh reading.
            (2, 31_000, 31_000, None),
            // Recovery tick at 45s MUST pair against seq 2 without spurious break.
            (3, 45_000, 14_000, Some(100.0)),
            // Another 31s pause + old timestamp (40 < 45): latest_read rejects it.
            (4, 76_000, 31_000, None),
            // Fresh timestamp after rejected old timestamp starts a new base (no pairing).
            (5, 90_000, 14_000, None),
            // Consecutive tick computes CPU against seq 5.
            (6, 105_000, 15_000, Some(100.0)),
            // System suspend (boot jumps 35s while monotonic only advances 15s) breaks pair.
            (7, 140_000, 15_000, None),
        ] {
            *time.lock().unwrap() = at(ms);
            advance(Duration::from_millis(delta)).await;
            until(|| slot.read(&clock).0.sequence == sequence).await;
            let snapshot = slot.read(&clock).0.snapshot.unwrap();
            assert_eq!(snapshot.sequence, sequence);
            assert_eq!(snapshot.cpu.map(|cpu| cpu.percent), expected);
        }
    };
    tokio::join!(serve, check);
    task.abort();

    // Delayed tick (29s, not skipped) followed by 16.1s pause to 45.1s (skips 45s tick
    // while boot delta is only 16.1s < 30s) must break the pair immediately on seq 3
    // and recover on seq 4 at 60s.
    let socket2 = dir.path().join("socket2");
    let listener2 = UnixListener::bind(&socket2).unwrap();
    let profile2 = unix(socket2.to_str().unwrap(), Some(id.clone()));
    let slot2 = Arc::new(Slot::default());
    let time2 = Arc::new(Mutex::new(at(0)));
    let clock2 = Clock {
        controlled: Some(time2.clone()),
    };
    let task2 = tokio::spawn(poll(slot2.clone(), Some(profile2), dns, clock2.clone()));
    let serve2 = async {
        for sec in [0u64, 29, 45, 60] {
            let (mut connection, _) = listener2.accept().await.unwrap();
            request(&mut connection, "/v1.53/info").await;
            reply(&mut connection, "200 OK", INFO).await;
            request(
                &mut connection,
                &format!("/v1.53/containers/{id}/stats?stream=false&one-shot=true"),
            )
            .await;
            let read = format!("2026-05-01T05:{:02}:{:02}Z", 30 + sec / 60, sec % 60);
            let stats = serde_json::json!({"id":id,"read":read,
                "os_type":"linux","cpu_stats":{"cpu_usage":{"total_usage":sec * 1_000_000_000u64}}});
            reply(&mut connection, "200 OK", stats.to_string()).await;
        }
    };
    let check2 = async {
        for (sequence, ms, delta, expected) in [
            (1, 0, 0, None),
            (2, 29_000, 29_000, Some(100.0)),
            (3, 45_100, 16_100, None),
            (4, 60_000, 14_900, Some(100.0)),
        ] {
            *time2.lock().unwrap() = at(ms);
            advance(Duration::from_millis(delta)).await;
            until(|| slot2.read(&clock2).0.sequence == sequence).await;
            let snapshot = slot2.read(&clock2).0.snapshot.unwrap();
            assert_eq!(snapshot.sequence, sequence);
            assert_eq!(snapshot.cpu.map(|cpu| cpu.percent), expected);
        }
    };
    tokio::join!(serve2, check2);
    task2.abort();

    // Even when two stats arrive 44.2s apart, an expired 45s info gap breaks the pair.
    let slot = Slot::default();
    let mut first = sample(0, 0);
    first.point.as_mut().unwrap().received = at(1_000);
    slot.start().finish(Ok(first), at(1_001));
    let mut second = sample(45_000, 44_000_000_000);
    second.point.as_mut().unwrap().measured = point(44_000, 0).measured;
    second.point.as_mut().unwrap().received = at(45_200);
    slot.start().finish(Ok(second), at(45_201));
    assert!(
        slot.read(&Clock::default())
            .0
            .snapshot
            .unwrap()
            .cpu
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn independent_slow_engines_skip_missed_ticks_and_do_not_queue_behind_each_other() {
    for count in [25, 80] {
        let dir = tempfile::tempdir().unwrap();
        let mut tasks = JoinSet::new();
        let mut slots = Vec::new();
        let current = Arc::new(Mutex::new(at(0)));
        let clock = Clock {
            controlled: Some(current.clone()),
        };
        let starts = Arc::new(AtomicUsize::new(0));
        let begin = Instant::now();
        let dns = Arc::new(Dns::default());
        for n in 0..count {
            let socket = dir.path().join(format!("{n}"));
            let listener = UnixListener::bind(&socket).unwrap();
            let slot = Arc::new(Slot::default());
            slots.push(slot.clone());
            tasks.spawn(poll(
                slot,
                Some(unix(socket.to_str().unwrap(), None)),
                dns.clone(),
                clock.clone(),
            ));
            let arrivals = starts.clone();
            tasks.spawn(async move {
                for ms in [0, 15_000, 30_000, 95_000] {
                    let (mut connection, _) = listener.accept().await.unwrap();
                    request(&mut connection, "/v1.53/info").await;
                    assert_eq!(begin.elapsed(), Duration::from_millis(ms));
                    arrivals.fetch_add(1, Ordering::Relaxed);
                    sleep(Duration::from_millis(4900)).await;
                    reply(&mut connection, "200 OK", INFO).await;
                }
            });
        }
        let mut previous = 0;
        for (index, ms) in [0, 15_000, 30_000, 95_000].into_iter().enumerate() {
            if index == 3 {
                assert!(
                    slots
                        .iter()
                        .all(|slot| slot.read(&clock).0.state(at(45_000)) == State::Online)
                );
            }
            *current.lock().unwrap() = at(ms);
            advance(Duration::from_millis(ms - previous)).await;
            until(|| starts.load(Ordering::Relaxed) == (index + 1) * count).await;
            for _ in 0..[0, 1, 10, 1][index] {
                for slot in &slots {
                    assert_eq!(slot.read(&clock).0.sequence, index as u64);
                }
            }
            previous = ms + 4900;
            *current.lock().unwrap() = at(previous);
            advance(Duration::from_millis(4900)).await;
            until(|| {
                slots
                    .iter()
                    .all(|slot| slot.read(&clock).0.sequence == index as u64 + 1)
            })
            .await;
            assert!(
                slots
                    .iter()
                    .all(|slot| slot.read(&clock).0.state(at(previous)) == State::Online)
            );
        }
        tasks.shutdown().await;
    }
}

#[tokio::test]
async fn invalid_chunks_and_non_utf8_info_are_unverified() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    let profile = unix(socket.to_str().unwrap(), None);
    let clock = Clock::default();
    let dns = Dns::default();
    for mode in ["chunked", "unknown-utf8", "ignored-utf8", "banner"] {
        let server = async {
            let (mut connection, _) = listener.accept().await.unwrap();
            if mode == "banner" {
                let _ = connection.write_all(b"SSH-2.0-test\r\n").await;
                let _ = connection.shutdown().await;
                return;
            }
            request(&mut connection, "/v1.53/info").await;
            match mode {
                "chunked" => {
                    connection
                        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nX\r\n")
                        .await
                        .unwrap();
                }
                "unknown-utf8" => {
                    reply(
                        &mut connection,
                        "200 OK",
                        b"{\"ID\":\"test-engine\",\"Name\":\"\xff\"}",
                    )
                    .await;
                }
                _ => {
                    reply(
                        &mut connection,
                        "200 OK",
                        b"{\"ID\":\"test-engine\",\"NCPU\":\"\xff\"}",
                    )
                    .await;
                }
            }
        };
        let (result, ()) = tokio::join!(profile.observe(&clock, &dns), server);
        assert_eq!(result.err(), Some(Failure::Unverified));
    }
}

#[tokio::test]
async fn bounded_headers_and_body_reject_even_a_valid_id_beyond_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    let profile = unix(socket.to_str().unwrap(), None);
    let clock = Clock::default();
    for (length, header, allowed) in [
        (1 << 20, 0, true),
        ((1 << 20) + 1, 0, false),
        (128, 65536, false),
    ] {
        let response = format!(
            "HTTP/1.1 200 OK\r\nX-Field: {}\r\nContent-Length: {length}\r\n\r\n{INFO}{}",
            "a".repeat(header),
            " ".repeat(length - INFO.len())
        );
        let server = async {
            let (mut connection, _) = listener.accept().await.unwrap();
            request(&mut connection, "/v1.53/info").await;
            let _ = connection.write_all(response.as_bytes()).await;
        };
        let dns = Dns::default();
        let (result, ()) = tokio::join!(profile.observe(&clock, &dns), server);
        assert_eq!(result.is_ok(), allowed);
    }
    let container = "a".repeat(64);
    let with_stats = unix(socket.to_str().unwrap(), Some(container.clone()));
    let stats_path = format!("/v1.53/containers/{container}/stats?stream=false&one-shot=true");
    let stats_base = format!(
        r#"{{"id":"{container}","read":"2026-03-01T04:05:06.123456789Z","os_type":"linux","cpu_stats":{{"cpu_usage":{{"total_usage":150000000}}}}}}"#
    );
    let info_full = format!("{INFO}{}", " ".repeat((1 << 20) - INFO.len()));
    for (stats_len, has_point) in [(1 << 20, true), ((1 << 20) + 1, false)] {
        let stats_body = format!("{stats_base}{}", " ".repeat(stats_len - stats_base.len()));
        let server = async {
            let (mut connection, _) = listener.accept().await.unwrap();
            request(&mut connection, "/v1.53/info").await;
            reply(&mut connection, "200 OK", info_full.as_bytes()).await;
            request(&mut connection, &stats_path).await;
            let _ = connection
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{stats_body}",
                        stats_body.len()
                    )
                    .as_bytes(),
                )
                .await;
        };
        let dns = Dns::default();
        let (result, ()) = tokio::join!(with_stats.observe(&clock, &dns), server);
        let sample = result.unwrap();
        assert_eq!(sample.point.is_some(), has_point);
    }
}

#[tokio::test(start_paused = true)]
async fn incomplete_responses_expire_and_optional_timeout_keeps_only_info() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    for mode in [
        "header",
        "body",
        "stats",
        "suspend",
        "suspend-identity",
        "suspend-http",
        "stats-at-budget",
        "stats-after-sleep",
    ] {
        let time = Arc::new(Mutex::new(at(0)));
        let clock = Clock {
            controlled: Some(time.clone()),
        };
        let profile = unix(socket.to_str().unwrap(), Some("a".repeat(64)));
        let seen = Arc::new(AtomicUsize::new(0));
        let sent = seen.clone();
        let server = async {
            let (mut connection, _) = listener.accept().await.unwrap();
            request(&mut connection, "/v1.53/info").await;
            match mode {
                "header" => connection.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap(),
                "body" => connection
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
                    .await
                    .unwrap(),
                "stats" | "stats-at-budget" | "stats-after-sleep" => {
                    reply(&mut connection, "200 OK", INFO).await;
                    request(
                        &mut connection,
                        &format!(
                            "/v1.53/containers/{}/stats?stream=false&one-shot=true",
                            "a".repeat(64)
                        ),
                    )
                    .await;
                }
                _ => {
                    *time.lock().unwrap() = at(5001);
                    let status = if mode == "suspend-http" {
                        "503 Unavailable"
                    } else {
                        "200 OK"
                    };
                    let body = if mode == "suspend-identity" {
                        r#"{"ID":"another"}"#
                    } else {
                        INFO
                    };
                    reply(&mut connection, status, body).await;
                }
            }
            if mode == "stats-at-budget" {
                *time.lock().unwrap() = at(5001);
            }
            if mode == "stats-after-sleep" {
                // Both the active-time deadline and the boot-time deadline
                // have passed when the collector next gets to run.
                *time.lock().unwrap() = at(55_001);
            }
            sent.store(1, Ordering::Relaxed);
            // Dropping a socket with unread bytes can signal reset instead of EOF.
            match connection.read(&mut [0]).await {
                Ok(n) => assert_eq!(n, 0),
                Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset),
            }
        };
        let wait = async {
            until(|| seen.load(Ordering::Relaxed) > 0).await;
            let duration = match mode {
                "stats" => 2001,
                "suspend" | "suspend-identity" | "suspend-http" => 0,
                _ => 5001,
            };
            advance(Duration::from_millis(duration)).await;
        };
        let dns = Dns::default();
        let begin = Instant::now();
        let (result, (), ()) = tokio::join!(profile.observe(&clock, &dns), server, wait);
        if mode == "stats" || mode == "stats-at-budget" {
            assert!(result.unwrap().point.is_none());
            if mode == "stats" {
                assert!(begin.elapsed() < Duration::from_secs(3));
            }
        } else {
            assert_eq!(result.err(), Some(Failure::Offline));
        }
    }
}
