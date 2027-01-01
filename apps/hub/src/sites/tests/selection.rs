use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    access::clock::{Clock, Time},
    sites::{
        Fleet, Selection,
        engine::Failure,
        observation::{Info, Point, Sample, Slot, State},
        profile::fingerprint,
        selection::LINUX,
    },
};

fn info() -> Value {
    json!({"ID":"invisible-engine","Name":"unpublished","OSType":"linux",
        "Architecture":"x86_64","NCPU":2,"MemTotal":2147483648u64,
        "CpuCfsPeriod":true,"CpuCfsQuota":true,"MemoryLimit":true})
}

#[test]
fn shared_fixture_pins_the_actual_release_and_both_serializers() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../../../fixtures/site-selection.json")).unwrap();
    let space = "1".repeat(32);
    let membership = "2".repeat(32);
    let site = "4".repeat(32);
    let slot = Arc::new(Slot::default());
    let fleet = Fleet {
        run_id: "3".repeat(32),
        slots: [(site.clone(), slot.clone())].into(),
    };
    let base = OffsetDateTime::parse("2026-03-01T04:05:06Z", &Rfc3339).unwrap();
    let at = |s: u64| Time {
        utc: base.unix_timestamp() + s as i64,
        boot: Duration::from_secs(s),
    };
    let clock = Clock {
        controlled: Some(Arc::new(Mutex::new(at(18)))),
    };
    let expected_id = fingerprint("invisible-engine").unwrap();
    for (s, usage) in [(0, 1), (15, 7_500_000_001)] {
        let sample = Sample {
            info: Info::parse(info().to_string().as_bytes(), expected_id, true).unwrap(),
            received: at(s),
            point: Some(Point {
                usage,
                received: at(s + 1),
                measured: base + Duration::from_secs(s),
            }),
        };
        slot.start().finish(Ok(sample), at(s + 1));
    }
    for browser in [true, false] {
        let membership = browser.then(|| membership.clone());
        let list = fleet
            .list(
                &clock,
                space.clone(),
                membership.clone(),
                std::iter::once(Ok((site.clone(), "Builder".into()))),
            )
            .unwrap();
        let mut request = json!({"releaseId":LINUX.release.release_id,"presetId":"development","parameters":{"cpu":1}});
        let mut expected = fixture.clone();
        if let Some(id) = membership {
            request["membershipId"] = json!(id);
        } else {
            for name in ["list", "validation"] {
                expected[name]
                    .as_object_mut()
                    .unwrap()
                    .remove("membershipId");
            }
        }
        let request: Selection = serde_json::from_value(request).unwrap();
        let result = fleet.validate(&clock, &space, &site, &request).unwrap();
        assert_eq!(json!({"list":list,"validation":result}), expected);
    }
    // Changing even whitespace in the release changes the selection ID.
    assert_eq!(
        LINUX.release.release_id,
        fixture["list"]["release"]["releaseId"]
    );
    assert_eq!(json!(LINUX.defaults()), json!({"cpu":1,"memoryMiB":1024}));
}

#[test]
fn each_requirement_fails_independently_and_reasons_are_stable() {
    let development = LINUX
        .effective(
            &serde_json::from_value(json!({
                "releaseId": LINUX.release.release_id, "presetId":"development","parameters":{}
            }))
            .unwrap(),
        )
        .unwrap();
    let expected_id = fingerprint("invisible-engine").unwrap();
    let check = |value: Value, route: bool, preset: bool| {
        let info = Info::parse(value.to_string().as_bytes(), expected_id, route).unwrap();
        LINUX.blockers(
            State::Online,
            Some(info),
            if preset {
                development
            } else {
                LINUX.defaults()
            },
        )
    };
    assert!(check(info(), true, true).is_empty());
    assert_eq!(check(info(), false, true), ["guestRouteMissing"]);
    for (key, value, reason) in [
        ("OSType", json!("windows"), "platformUnsupported"),
        ("Architecture", json!("arm64"), "platformUnsupported"),
        ("CpuCfsPeriod", json!(false), "cpuLimitUnsupported"),
        ("CpuCfsQuota", json!(false), "cpuLimitUnsupported"),
        ("MemoryLimit", json!(false), "memoryLimitUnsupported"),
        ("NCPU", json!(1), "cpuExceedsTotal"),
        ("MemTotal", json!(1_073_741_824), "memoryExceedsTotal"),
    ] {
        let mut data = info();
        data[key] = value;
        assert_eq!(check(data.clone(), true, true), [reason]);
        if key == "NCPU" || key == "MemTotal" {
            assert!(check(data.clone(), true, false).is_empty());
        }
        data.as_object_mut().unwrap().remove(key);
        assert_eq!(check(data, true, false), ["requirementsUnknown"]);
    }
    let mut data = info();
    data["OSType"] = json!("windows");
    data["NCPU"] = json!(1);
    data["MemTotal"] = json!(2_147_483_647);
    data["CpuCfsPeriod"] = json!(false);
    data["CpuCfsQuota"] = json!(false);
    data["MemoryLimit"] = json!(false);
    data["Architecture"] = Value::Null;
    assert_eq!(
        check(data, false, true),
        [
            "requirementsUnknown",
            "platformUnsupported",
            "cpuLimitUnsupported",
            "memoryLimitUnsupported",
            "cpuExceedsTotal",
            "memoryExceedsTotal",
            "guestRouteMissing"
        ]
    );
    for (state, reason) in [
        (State::Pending, "pending"),
        (State::Offline, "offline"),
        (State::Unverified, "unverified"),
        (State::Stale, "stale"),
    ] {
        assert_eq!(
            LINUX.blockers(
                state,
                Info::parse(br#"{"ID":"invisible-engine"}"#, expected_id, false),
                LINUX.defaults()
            ),
            [reason]
        );
    }
}

#[test]
fn offline_and_unverified_cards_preserve_last_snapshot_with_growing_age_until_reconnect() {
    let space = "1".repeat(32);
    let site = "4".repeat(32);
    let slot = Arc::new(Slot::default());
    let fleet = Fleet {
        run_id: "3".repeat(32),
        slots: [(site.clone(), slot.clone())].into(),
    };
    let base = OffsetDateTime::parse("2026-03-01T04:05:06Z", &Rfc3339).unwrap();
    let at = |s: u64| Time {
        utc: base.unix_timestamp() + s as i64,
        boot: Duration::from_secs(s),
    };
    let time = Arc::new(Mutex::new(at(5)));
    let clock = Clock {
        controlled: Some(time.clone()),
    };
    let expected_id = fingerprint("invisible-engine").unwrap();
    let sample = |s| Sample {
        info: Info::parse(info().to_string().as_bytes(), expected_id, true).unwrap(),
        received: at(s),
        point: None,
    };
    slot.start().finish(Ok(sample(0)), at(0));
    slot.start().finish(Err(Failure::Offline), at(5));

    let read_card = || {
        let list = fleet
            .list(
                &clock,
                space.clone(),
                None,
                std::iter::once(Ok((site.clone(), "Builder".into()))),
            )
            .unwrap();
        serde_json::to_value(list).unwrap()["items"][0].clone()
    };
    let validate = || {
        let request: Selection = serde_json::from_value(json!({
            "releaseId": LINUX.release.release_id,
            "presetId": null,
            "parameters": {}
        }))
        .unwrap();
        serde_json::to_value(fleet.validate(&clock, &space, &site, &request).unwrap()).unwrap()
    };

    let offline_5s = read_card();
    assert_eq!(offline_5s["state"], "offline");
    assert_eq!(offline_5s["sequence"], 2);
    assert_eq!(offline_5s["blockers"], json!(["offline"]));
    assert_eq!(offline_5s["snapshot"]["sequence"], 1);
    assert_eq!(offline_5s["snapshot"]["ageMs"], 5000);
    let check_offline = validate();
    assert_eq!(check_offline["compatible"], false);
    assert_eq!(check_offline["blockers"], json!(["offline"]));

    *time.lock().unwrap() = at(15);
    let offline_15s = read_card();
    assert_eq!(offline_15s["state"], "offline");
    assert_eq!(offline_15s["snapshot"]["sequence"], 1);
    assert_eq!(offline_15s["snapshot"]["ageMs"], 15000);

    slot.start().finish(Err(Failure::Unverified), at(16));
    *time.lock().unwrap() = at(20);
    let unverified = read_card();
    assert_eq!(unverified["state"], "unverified");
    assert_eq!(unverified["sequence"], 3);
    assert_eq!(unverified["blockers"], json!(["unverified"]));
    assert_eq!(unverified["snapshot"]["sequence"], 1);
    assert_eq!(unverified["snapshot"]["ageMs"], 20000);

    slot.start().finish(Ok(sample(25)), at(25));
    *time.lock().unwrap() = at(26);
    let recovered = read_card();
    assert_eq!(recovered["state"], "online");
    assert_eq!(recovered["sequence"], 4);
    assert_eq!(recovered["blockers"], json!([]));
    assert_eq!(recovered["snapshot"]["sequence"], 4);
    assert_eq!(recovered["snapshot"]["ageMs"], 1000);
    let check_ok = validate();
    assert_eq!(check_ok["compatible"], true);
    assert_eq!(check_ok["sequence"], 4);
}
