use ratatui::{Terminal, backend::TestBackend};

use super::*;
use crate::{
    metrics::{ProtocolRate, ProtocolRates, TrafficRate},
    monitor::{Packet, TrafficStats},
    sockets::{ConnectionHealth, Process, TcpInfo, TcpMetrics},
};

#[test]
fn updates_ingress_below_the_interface_and_displays_multiple_addresses() -> Result<()> {
    let interface = NetworkInterface {
        index: 2,
        addresses: Some(vec![
            ("192.0.2.1".parse()?, 24),
            ("2001:db8:65a1:4f2a:8d3c:1f2e:9b7a:c4d1".parse()?, 64),
            ("fe80::1".parse()?, 64),
        ]),
        mtu: Some(1500),
        is_up: true,
    };
    let mut overview = Overview {
        started: Instant::now(),
        interface: Some(interface),
        stats: Some(Directional::default()),
        history: Directional::default(),
        flows: Some(Rc::default()),
        flow_activity: ActivityLimits::new(5, 30)?,
        inspector: None,
        packets: None,
        owners_error: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(64, 14))?;
    let mut nav = Navigation::default();

    terminal.draw(|frame| render(frame, "eth0", Duration::ZERO, &overview, &mut nav, false))?;
    let first = terminal.backend().to_string();
    assert!(first.contains(" 0 bps "));
    assert!(first.lines().any(|row| {
        ["Total", " 0 B ", " 0 packets"]
            .iter()
            .all(|value| row.contains(value))
    }));

    let ingress = Snapshot {
        packets: 13,
        bytes: 1 << 30,
        interval_packets: 5,
        current: TrafficRate {
            mbps: 8.0,
            pps: 3.0,
        },
        average: TrafficRate {
            mbps: 4.0,
            pps: 6.0,
        },
        peak: TrafficRate {
            mbps: 10.0,
            pps: 9.0,
        },
        protocols: ProtocolRates {
            tcp: ProtocolRate {
                rate: TrafficRate {
                    mbps: 2.0,
                    pps: 3.0,
                },
                packets: 2,
            },
            ..ProtocolRates::default()
        },
    };
    let egress = Snapshot {
        packets: 7,
        interval_packets: 3,
        current: TrafficRate {
            mbps: 0.5,
            pps: 2.0,
        },
        ..Snapshot::default()
    };
    overview.stats = Some(Directional { ingress, egress });
    terminal.draw(|frame| {
        render(
            frame,
            "eth0",
            Duration::from_secs(1),
            &overview,
            &mut nav,
            false,
        )
    })?;

    let second = terminal.backend().to_string();
    assert!(second.contains("eth0 | 00:00:01"));
    assert!(second.contains("INTERFACE  UP  MTU 1500"));
    // An address moves to the next line when it does not fit.
    assert!(second.contains("Address    192.0.2.1/24  "));
    assert!(second.contains("           2001:db8:65a1:4f2a:8d3c:1f2e:9b7a:c4d1/64  "));
    assert!(second.contains("fe80::1/64"));
    assert!(second.find("INTERFACE").unwrap() < second.find("TRAFFIC").unwrap());
    for values in [
        ["Current", "8.00 Mbps", "500 Kbps"],
        ["Average", "4.00 Mbps", "6 pps"],
        ["Peak", "10.0 Mbps", "9 pps"],
        ["Total", "1.00 GiB", "13 packets"],
    ] {
        assert!(
            second
                .lines()
                .any(|row| values.iter().all(|value| row.contains(value)))
        );
    }

    terminal.backend_mut().resize(80, 24);
    for (second, mbps, packets) in [(1, 0.0, 0), (2, 1000.0, 20), (3, 0.0, 4)] {
        TrafficHistory::record_both(
            &mut overview.history,
            Duration::from_secs(second),
            Some(Directional::from_fn(|_| charts::TrafficSample {
                mbps,
                packets,
            })),
        );
    }
    terminal.draw(|frame| {
        render(
            frame,
            "eth0",
            Duration::from_secs(3),
            &overview,
            &mut nav,
            false,
        )
    })?;
    let dashboard = terminal.backend().to_string();
    let ingress = dashboard.find("TRAFFIC").unwrap();
    let bandwidth = dashboard.find("BANDWIDTH").unwrap();
    let packets = dashboard.find("PACKETS IN").unwrap();
    assert!(ingress < bandwidth && bandwidth < packets);
    assert_eq!(dashboard.matches("Last 1m 04s").count(), 4);
    assert!(dashboard.matches("1G ┤").count() == 2);
    // The peak fills the whole height of the graph, between two samples of zero.
    assert!(dashboard.contains("⡇") && dashboard.contains("⢀⣇"));
    let protocols = dashboard.find("PROTOCOL").unwrap();
    let footer = dashboard.find("[Q] Quit").unwrap();
    assert!(packets < protocols && protocols < footer);
    assert!(
        dashboard
            .lines()
            .any(|row| row.contains("TCP") && row.contains("2.00 Mbps") && row.contains("25.0%"))
    );
    assert!(dashboard.contains("UDP"));
    assert!(dashboard.contains("ICMP"));
    assert!(dashboard.contains("OTHER"));
    assert!(dashboard.contains("[Overview]      Flows"));
    assert!(dashboard.contains("[Q] Quit  [P] Pause  [R] Reset stats  [?] Help"));

    nav.help = true;
    terminal.draw(|frame| {
        render(
            frame,
            "eth0",
            Duration::from_secs(3),
            &overview,
            &mut nav,
            true,
        )
    })?;
    let help = terminal.backend().to_string();
    assert!(help.contains("[P] Resume"));
    assert!(help.contains("[?] or [Esc] Close help"));
    Ok(())
}

#[test]
fn renders_each_flow_group_beside_the_overview_tab() -> Result<()> {
    let started = Instant::now();
    let flow_activity = ActivityLimits::new(5, 30)?;
    let mut collector = FlowCollector::new(started, flow_activity);
    let sampled_at = Duration::from_secs(40);
    let flows = collector.sample(
        Some(
            [
                (
                    crate::monitor::FlowKey {
                        remote: "10.0.0.250:40000".parse()?,
                        local: "192.0.2.1:443".parse()?,
                        protocol: 6,
                    },
                    crate::bpf::types::skarn_flow_stats {
                        ingress: TrafficStats {
                            packets: 8_421,
                            bytes: 5_288_750,
                        },
                        egress: TrafficStats::default(),
                        first_seen: 1,
                        last_seen: sampled_at.as_nanos() as u64,
                    },
                ),
                (
                    crate::monitor::FlowKey {
                        remote: "10.0.0.99:41000".parse()?,
                        local: "192.0.2.99:443".parse()?,
                        protocol: 17,
                    },
                    crate::bpf::types::skarn_flow_stats {
                        ingress: TrafficStats {
                            packets: 1,
                            bytes: 64,
                        },
                        egress: TrafficStats::default(),
                        first_seen: 1,
                        last_seen: 1,
                    },
                ),
            ]
            .into(),
        ),
        10_151_000,
        started + Duration::from_secs(1),
        sampled_at,
    );
    let overview = Overview {
        started,
        interface: None,
        stats: None,
        history: Directional::default(),
        flows,
        flow_activity,
        inspector: None,
        packets: None,
        owners_error: None,
    };
    let mut terminal = Terminal::new(TestBackend::new(80, 16))?;
    let mut nav = Navigation::default();
    nav.next_tab();
    for (selected, column, address) in [
        ("[Remote]", "REMOTE", "10.0.0.250"),
        ("[Local]", "LOCAL", "192.0.2.1"),
        ("[Process]", "PROCESS", "No local process"),
        ("[Flow]", "FLOW", "TCP 192.0.2.1:443"),
    ] {
        terminal.draw(|frame| {
            render(
                frame,
                "eth0",
                Duration::from_secs(1),
                &overview,
                &mut nav,
                false,
            )
        })?;
        let screen = terminal.backend().to_string();
        let lines: Vec<_> = screen.lines().collect();
        let tabs = lines
            .iter()
            .position(|line| line.contains("Overview      [Flows]"))
            .unwrap();
        assert!(lines[tabs - 1].trim_matches(['"', ' ']).is_empty());
        assert!(lines[tabs + 1].trim_matches(['"', ' ']).is_empty());
        assert!(screen.contains(selected));
        assert!(screen.contains("[A] Show inactive"));
        assert!(!screen.contains("10.0.0.99") && !screen.contains("192.0.2.99"));
        assert!(screen.lines().any(|line| {
            [column, "▼IN", "▼OUT", "SHARE"]
                .iter()
                .all(|field| line.contains(field))
                && line.contains("FLOWS") == (column != "FLOW")
        }));
        assert!(screen.lines().any(|line| {
            ["● ", address, "42.3 Mbps", "0 bps", "52.1%"]
                .iter()
                .all(|field| line.contains(field))
        }));
        nav.list_mut().next_group();
    }
    assert!(terminal.backend().to_string().contains("10.0.0.250:40000"));
    nav.list_mut().toggle_inactive();
    terminal.draw(|frame| {
        render(
            frame,
            "eth0",
            Duration::from_secs(1),
            &overview,
            &mut nav,
            false,
        )
    })?;
    let screen = terminal.backend().to_string();
    assert!(screen.contains("[A] Hide inactive"));
    assert!(screen.lines().any(|line| line.contains("○ 10.0.0.99")));
    Ok(())
}

#[test]
fn marks_metrics_unavailable_when_the_interface_is_unavailable() {
    let [_, current, _, _, total] = &traffic::interface_lines(None, 64)[..] else {
        panic!("expected a header and four rows");
    };
    for (line, label) in [(current, "Current"), (total, "Total")] {
        let line = line.to_string();
        assert!(line.starts_with(label));
        assert_eq!(line.matches(UNAVAILABLE).count(), 4);
    }
}

const SECOND: u64 = 1_000_000_000;

/// Feeds samples with one flow per `(port, first_seen, packets)`, using 1000-byte packets.
struct FlowFeed {
    collector: FlowCollector,
    display: Display,
    nav: Navigation,
}

impl FlowFeed {
    fn new() -> Result<Self> {
        let started = Instant::now();
        let flow_activity = ActivityLimits::new(5, 30)?;
        let mut nav = Navigation::default();
        nav.next_tab();
        // Remote, Local, Process, Flow.
        (0..3).for_each(|_| nav.list_mut().next_group());
        Ok(Self {
            collector: FlowCollector::new(started, flow_activity),
            display: Display {
                live: Overview {
                    started,
                    interface: None,
                    stats: Some(Directional::default()),
                    history: Directional::default(),
                    flows: None,
                    flow_activity,
                    inspector: None,
                    packets: None,
                    owners_error: None,
                },
                paused: None,
            },
            nav,
        })
    }

    fn counters(second: u64, flows: &[(u16, u64, u64)]) -> FlowCounters {
        flows
            .iter()
            .map(|&(port, first_seen, packets)| {
                (
                    crate::monitor::FlowKey {
                        remote: ([10, 0, 0, 1], port).into(),
                        local: ([192, 0, 2, 1], 443).into(),
                        protocol: 6,
                    },
                    crate::bpf::types::skarn_flow_stats {
                        ingress: TrafficStats {
                            packets,
                            bytes: packets * 1000,
                        },
                        egress: TrafficStats::default(),
                        first_seen: first_seen * SECOND,
                        last_seen: second * SECOND,
                    },
                )
            })
            .collect()
    }

    fn sample(&mut self, second: u64, flows: &[(u16, u64, u64)]) {
        let time = Duration::from_secs(second);
        let now = self.display.live.started + time;
        let flows = self
            .collector
            .sample(Some(Self::counters(second, flows)), 0, now, time);
        self.display
            .update(time, Some(Directional::default()), flows);
    }

    fn screen(&mut self, width: u16, height: u16) -> Result<Terminal<TestBackend>> {
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        terminal.draw(|frame| {
            render(
                frame,
                "eth0",
                Duration::from_secs(9),
                self.display.shown(),
                &mut self.nav,
                self.display.paused.is_some(),
            )
        })?;
        Ok(terminal)
    }

    fn text(&mut self) -> Result<String> {
        Ok(self.screen(80, 24)?.backend().to_string())
    }

    fn highlighted(&mut self) -> Result<String> {
        let terminal = self.screen(80, 24)?;
        Ok(terminal
            .backend()
            .buffer()
            .content()
            .iter()
            // The active tab above the list is also reversed.
            .skip(5 * 80)
            .filter(|cell| cell.modifier.contains(ratatui::style::Modifier::REVERSED))
            .map(|cell| cell.symbol())
            .collect())
    }

    /// The dim part of the row that contains the text.
    fn dimmed(&mut self, text: &str) -> Result<String> {
        let terminal = self.screen(80, 24)?;
        let mut rows = terminal.backend().buffer().content().chunks(80);
        let row = rows
            .find(|row| {
                let line: String = row.iter().map(|cell| cell.symbol()).collect();
                line.contains(text)
            })
            .context("No row contains the text")?;
        Ok(row
            .iter()
            .filter(|cell| cell.modifier.contains(ratatui::style::Modifier::DIM))
            .map(|cell| cell.symbol())
            .collect())
    }
}

#[test]
fn selection_follows_a_flow_when_the_list_changes() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 30), (1002, 1, 20), (1003, 1, 10)]);
    assert!(feed.highlighted()?.is_empty());

    // The first Enter only selects, so a reordered list cannot open an unseen flow.
    feed.display.enter(&mut feed.nav);
    assert!(feed.display.live.inspector.is_none());
    assert!(feed.highlighted()?.contains(":1001"));
    feed.display.arrow(&mut feed.nav, true);
    assert!(feed.highlighted()?.contains(":1002"));

    feed.sample(2, &[(1001, 1, 31), (1002, 1, 20), (1003, 1, 90)]);
    assert!(feed.highlighted()?.contains(":1002"));

    // 1002 was last in the list, so the new last row takes the selection.
    feed.sample(3, &[(1001, 1, 32), (1003, 1, 190)]);
    assert!(feed.highlighted()?.contains(":1001"));

    feed.display.arrow(&mut feed.nav, false);
    assert!(feed.highlighted()?.contains(":1003"));
    feed.display.arrow(&mut feed.nav, false);
    assert!(feed.highlighted()?.is_empty());
    Ok(())
}

#[test]
fn inspector_follows_eviction_recreation_and_missing_samples() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 1000)]);
    feed.display.enter(&mut feed.nav);
    feed.display.enter(&mut feed.nav);
    feed.sample(2, &[(1001, 1, 3000)]);
    let screen = feed.text()?;
    for value in [
        "TCP 192.0.2.1:443 ↔ 10.0.0.1:1001  ACTIVE",
        "First seen 1s ago    Last seen 0s ago    Share 100.0%",
        "Current    16.0 Mbps   2000 pps",
        "Average    24.0 Mbps   3000 pps",
        "Peak       16.0 Mbps   2000 pps",
        "Total      2.86 MiB    3000 packets",
        "Avg packet 1000 B ",
        "BANDWIDTH",
        "20M ┤",
    ] {
        assert!(screen.contains(value), "{value} missing in\n{screen}");
    }

    feed.sample(4, &[(2000, 3, 5)]);
    let screen = feed.text()?;
    assert!(screen.contains("EVICTED") && screen.contains(" 3000 packets"));
    assert!(screen.contains("Last seen 2s ago") && screen.contains("Current       —"));

    feed.sample(5, &[(1001, 5, 7)]);
    let screen = feed.text()?;
    assert!(screen.contains("ACTIVE") && screen.contains(" 7 packets"));
    assert!(screen.contains("First seen 0s ago"));
    // The new instance does not inherit the old peak or graph.
    assert!(screen.contains("Peak       56.0 Kbps   7 pps"));
    assert!(!screen.contains("20M ┤"));

    feed.display.update(Duration::from_secs(6), None, None);
    let screen = feed.text()?;
    assert!(screen.contains("UNAVAILABLE") && screen.contains(" 7 packets"));
    Ok(())
}

#[test]
fn pause_and_escape_apply_to_the_inspector() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 1000)]);
    feed.display.enter(&mut feed.nav);
    feed.display.toggle_pause(Duration::from_secs(1));
    feed.sample(2, &[(1001, 1, 3000)]);
    feed.display.enter(&mut feed.nav);
    assert!(feed.text()?.contains(" 1000 packets"));
    feed.display.toggle_pause(Duration::from_secs(2));
    assert!(feed.text()?.contains(" 3000 packets"));

    feed.nav.help = true;
    assert!(feed.display.back(&mut feed.nav));
    assert!(feed.display.live.inspector.is_some());
    assert!(feed.display.back(&mut feed.nav));
    assert!(feed.highlighted()?.contains(":1001"));
    assert!(!feed.display.back(&mut feed.nav));
    Ok(())
}

#[test]
fn inspector_fits_a_narrow_terminal() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 1000)]);
    feed.display.enter(&mut feed.nav);
    feed.display.enter(&mut feed.nav);
    let screen = feed.screen(40, 24)?.backend().to_string();
    for value in [
        "TCP 192.0.2.1:443",
        "↔ 10.0.0.1:1001",
        "[Esc] Back",
        "1000 pps",
    ] {
        assert!(screen.contains(value), "{value} missing in\n{screen}");
    }
    Ok(())
}

#[test]
fn reset_clears_the_inspector_peak_but_keeps_the_flow_totals() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 1000)]);
    feed.display.enter(&mut feed.nav);
    feed.display.enter(&mut feed.nav);
    feed.sample(2, &[(1001, 1, 3000)]);
    feed.display.toggle_pause(Duration::from_secs(2));

    let time = Duration::from_secs(3);
    let flows = feed.collector.reset(
        Some(FlowFeed::counters(3, &[(1001, 1, 4000)])),
        0,
        feed.display.live.started + time,
        time,
    );
    feed.display.reset(flows, time);
    for _ in 0..2 {
        let screen = feed.text()?;
        assert!(screen.contains(" 4000 packets"));
        assert!(screen.contains("Current       0 bps       0 pps"));
        assert!(screen.contains("Peak          0 bps       0 pps"));
        assert!(!screen.contains(|c| ('⠁'..='⣿').contains(&c)));
        feed.display.toggle_pause(time);
    }
    Ok(())
}

#[test]
fn opens_an_address_and_returns_to_it() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.nav.list_mut().next_group();
    let time = Duration::from_secs(1);
    let mut counters = FlowFeed::counters(1, &[(1001, 1, 30), (1002, 1, 20)]);
    let other = crate::monitor::FlowKey {
        remote: "10.0.0.2:5000".parse()?,
        local: "192.0.2.1:443".parse()?,
        protocol: 17,
    };
    let stats = *counters.values().next().unwrap();
    counters.insert(
        other,
        crate::bpf::types::skarn_flow_stats {
            ingress: TrafficStats {
                bytes: 1,
                ..stats.ingress
            },
            ..stats
        },
    );
    let now = feed.display.live.started + time;
    let flows = feed.collector.sample(Some(counters), 0, now, time);
    feed.display
        .update(time, Some(Directional::default()), flows);

    feed.display.enter(&mut feed.nav);
    assert!(feed.highlighted()?.contains("10.0.0.1 "));
    feed.display.enter(&mut feed.nav);
    let screen = feed.text()?;
    assert!(screen.contains("REMOTE 10.0.0.1  [Esc] Back"));
    assert!(screen.contains(":1001") && screen.contains(":1002"));
    assert!(!screen.contains("10.0.0.2"));

    feed.display.arrow(&mut feed.nav, true);
    feed.display.arrow(&mut feed.nav, true);
    feed.display.enter(&mut feed.nav);
    assert!(
        feed.text()?
            .contains("FLOW  TCP 192.0.2.1:443 ↔ 10.0.0.1:1002")
    );

    assert!(feed.display.back(&mut feed.nav));
    assert!(feed.highlighted()?.contains(":1002"));
    assert!(feed.display.back(&mut feed.nav));
    assert!(feed.highlighted()?.contains("10.0.0.1 "));
    assert!(feed.text()?.contains("[Remote]"));

    // The same filter works from the local group.
    feed.nav.list_mut().next_group();
    feed.display.enter(&mut feed.nav);
    feed.display.enter(&mut feed.nav);
    let screen = feed.text()?;
    assert!(screen.contains("LOCAL 192.0.2.1  [Esc] Back"));
    assert!(screen.contains(":1001") && screen.contains("10.0.0.2:5000"));
    Ok(())
}

#[test]
fn filter_narrows_the_list_and_escape_removes_it() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 30), (1002, 1, 20)]);
    feed.nav.list_mut().edit_filter();
    assert_eq!(feed.nav.view(feed.display.shown()), View::Filter);
    ":1002"
        .chars()
        .for_each(|c| feed.nav.list_mut().type_filter(c));
    let screen = feed.text()?;
    assert!(screen.contains("FILTER  :1002") && screen.contains("[Esc] Clear"));
    assert!(screen.contains("10.0.0.1:1002") && !screen.contains("10.0.0.1:1001"));

    feed.nav.list_mut().type_filter('x');
    assert!(feed.text()?.contains("No flows match the filter"));
    feed.nav.list_mut().erase_filter();
    feed.nav.list_mut().apply_filter();
    feed.display.enter(&mut feed.nav);
    assert!(feed.highlighted()?.contains(":1002"));

    // Escape removes the filter before it can quit.
    assert!(feed.display.back(&mut feed.nav));
    assert!(feed.text()?.contains("10.0.0.1:1001"));
    assert!(!feed.display.back(&mut feed.nav));
    Ok(())
}

#[test]
fn refreshes_at_a_fixed_pace_and_recovers_from_a_delay() {
    let start = Instant::now();
    let at = |milliseconds| start + Duration::from_millis(milliseconds);
    assert_eq!(refresh_after(start, at(3)), at(1000));
    assert_eq!(refresh_after(start, at(400)), at(1000));
    for late in [900, 1000, 4000] {
        assert_eq!(refresh_after(start, at(late)), at(late + 1000));
    }
}

#[test]
fn groups_flows_by_process_and_remembers_a_closed_socket() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    let flows = [(1001, 1, 30), (1002, 1, 20), (1003, 1, 10)];
    let key = |port| crate::monitor::FlowKey {
        remote: ([10, 0, 0, 1], port).into(),
        local: ([192, 0, 2, 1], 443).into(),
        protocol: 6,
    };
    let (nginx, curl) = (Process::new(80, "nginx"), Process::new(90, "curl"));
    feed.collector
        .set_owners(SocketOwners::of([(key(1001), nginx), (key(1002), curl)]));
    feed.sample(1, &flows);
    let wide = feed.screen(110, 24)?.backend().to_string();
    let row = |port| wide.lines().find(|line| line.contains(port)).unwrap();
    assert!(row(":1001").contains("nginx") && row(":1002").contains("curl"));
    assert!(row(":1003").contains(UNAVAILABLE));

    // The sockets are gone, but the flows are still in the list. A new flow with the same
    // ends can belong to another process.
    feed.collector.set_owners(SocketOwners::default());
    feed.sample(2, &[(1001, 1, 60), (1002, 2, 25), (1003, 1, 11)]);
    feed.nav.list_mut().type_filter('n');
    "ginx"
        .chars()
        .for_each(|c| feed.nav.list_mut().type_filter(c));
    let screen = feed.text()?;
    assert!(screen.contains(":1001") && !screen.contains(":1002"));
    feed.nav.list_mut().clear_filter();

    (0..3).for_each(|_| feed.nav.list_mut().next_group());
    let screen = feed.text()?;
    assert!(screen.contains("[Process]") && screen.contains("● nginx (80) "));
    assert!(screen.contains("● No local process") && !screen.contains("curl"));
    feed.display.enter(&mut feed.nav);
    feed.display.enter(&mut feed.nav);
    let screen = feed.text()?;
    assert!(screen.contains("SKARN / FLOWS / nginx (80)"));
    assert!(screen.contains(":1001") && !screen.contains(":1003"));
    assert!(feed.display.back(&mut feed.nav));
    assert!(feed.highlighted()?.contains("nginx (80)"));
    Ok(())
}

#[test]
fn inspector_shows_the_connection_until_it_closes() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 1000)]);
    feed.display.enter(&mut feed.nav);
    feed.display.enter(&mut feed.nav);
    let set = |feed: &mut FlowFeed, info| {
        let inspector = feed.display.live.inspector.as_mut().unwrap();
        inspector.set_connection(&info);
        feed.text()
    };
    assert!(set(&mut feed, Ok(None))?.contains("CONNECTION  No socket on this machine"));
    let info = TcpInfo {
        state: "ESTABLISHED",
        metrics: Some(TcpMetrics {
            rtt: Some(Duration::from_micros(12_340)),
            rtt_variation: Duration::from_micros(800),
            minimum_rtt: None,
            retransmitted: 30,
            data_segments_sent: 1000,
            congestion_window: 10,
            segment_size: 1448,
            algorithm: "cubic".to_owned(),
        }),
    };
    let screen = set(&mut feed, Ok(Some(info)))?;
    for value in [
        "Process —    First seen",
        "CONNECTION  ESTABLISHED  cubic",
        "RTT 12.3 ms ± 800 µs    Min RTT —    Retransmitted 30 (3.0%)",
        "Window 10 × 1448 B",
    ] {
        assert!(screen.contains(value), "{value} missing in\n{screen}");
    }
    let ending = TcpInfo {
        state: "TIME WAIT",
        metrics: None,
    };
    let screen = set(&mut feed, Ok(Some(ending)))?;
    assert!(screen.contains("CONNECTION  TIME WAIT") && screen.contains("RTT 12.3 ms"));
    let screen = set(&mut feed, Ok(None))?;
    assert!(screen.contains("CONNECTION  CLOSED") && screen.contains("RTT 12.3 ms"));
    let screen = set(&mut feed, Err(anyhow::anyhow!("no permission")))?;
    assert!(screen.contains("CONNECTION  no permission"));
    Ok(())
}

#[test]
fn title_shows_the_view_and_the_pause() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 30)]);
    assert!(feed.text()?.contains("SKARN / FLOWS  "));
    assert!(!feed.text()?.contains("PAUSED"));
    feed.display.toggle_pause(Duration::from_secs(1));
    assert!(feed.text()?.contains(" PAUSED   eth0 | "));
    feed.nav.help = true;
    assert!(feed.text()?.contains("SKARN / HELP"));
    Ok(())
}

#[test]
fn graphs_use_the_whole_screen() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.nav.previous_tab();
    feed.sample(1, &[]);
    for (width, height) in [(80, 24), (100, 30), (200, 60)] {
        let screen = feed.screen(width, height)?.backend().to_string();
        let lines: Vec<_> = screen.lines().collect();
        let blank = lines
            .iter()
            .rev()
            .take_while(|line| !line.contains("OTHER"))
            .filter(|line| line.trim_matches(['"', ' ']).is_empty())
            .count();
        assert_eq!(blank, 0, "{screen}");
        assert!(screen.contains("INTERFACE") && screen.contains("OTHER"));
    }
    Ok(())
}

#[test]
fn colors_states_and_highlights_the_whole_selected_row() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 30), (1002, 1, 20)]);
    feed.display.enter(&mut feed.nav);
    let terminal = feed.screen(120, 24)?;
    let row = |port: &str| {
        let cells = terminal.backend().buffer().content();
        cells
            .chunks(120)
            .find(|row| {
                let text: String = row.iter().map(|cell| cell.symbol()).collect();
                text.contains(port)
            })
            .unwrap()
    };
    assert!(row(":1001").iter().all(|cell| {
        cell.fg == theme::ACCENT && cell.modifier.contains(ratatui::style::Modifier::REVERSED)
    }));
    for color in [theme::BANDWIDTH, theme::PACKETS, theme::GOOD] {
        assert!(row(":1002").iter().any(|cell| cell.fg == color));
    }
    Ok(())
}

#[test]
fn longest_flow_fits_one_row_with_its_metrics() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    let time = Duration::from_secs(1);
    let key = crate::monitor::FlowKey {
        remote: "255.255.255.255:65535".parse()?,
        local: "255.255.255.255:65535".parse()?,
        protocol: 17,
    };
    let stats = crate::bpf::types::skarn_flow_stats {
        ingress: TrafficStats {
            packets: 12_345_678,
            bytes: 1_249_998_750,
        },
        egress: TrafficStats::default(),
        first_seen: 0,
        last_seen: SECOND,
    };
    let now = feed.display.live.started + time;
    let flows = feed
        .collector
        .sample(Some([(key, stats)].into()), 0, now, time);
    feed.display
        .update(time, Some(Directional::default()), flows);

    for (width, flow) in [
        (80, "● UDP 255.255.255.255:65535 ↔ 255.255.255.255:65535 "),
        (86, "● UDP 255.255.255.255:65535↔255.255.255.255:65535 "),
    ] {
        let screen = feed.screen(width, 24)?.backend().to_string();
        assert!(
            screen.lines().any(|line| {
                [flow, "10.0 Gbps ", " 0 bps ", "100.0%"]
                    .iter()
                    .all(|value| line.contains(value))
            }),
            "{screen}"
        );
    }
    Ok(())
}

fn packet(milliseconds: u64, flags: u8, payload: u32) -> Packet {
    let mut packet = crate::monitor::sample_packet(Duration::from_millis(milliseconds), payload);
    packet.tcp.as_mut().unwrap().flags = flags;
    packet
}

/// Opens the packets of flow 1001 at second 2.
fn packet_feed() -> Result<FlowFeed> {
    let mut feed = FlowFeed::new()?;
    feed.sample(1, &[(1001, 1, 1000)]);
    feed.display.enter(&mut feed.nav);
    feed.display.enter(&mut feed.nav);
    assert!(feed.display.captured_flow().is_none());
    assert!(feed.text()?.contains("[C] Capture packets"));
    feed.display.toggle_pause(Duration::from_secs(1));
    feed.display
        .open_packets(&mut feed.nav, Duration::from_secs(2));
    assert_eq!(feed.display.captured_flow().unwrap().remote.port(), 1001);
    assert!(feed.text()?.contains("Waiting for packets"));
    Ok(feed)
}

#[test]
fn lists_captured_headers_with_the_newest_first() -> Result<()> {
    let mut feed = packet_feed()?;
    let packets = [packet(2001, 0x02, 0), packet(2500, 0x18, 900)];
    assert!(feed.display.record_packets(&mut feed.nav, &packets, 12));
    assert!(!feed.display.record_packets(&mut feed.nav, &[], 12));
    let screen = feed.text()?;
    assert!(screen.contains("PACKETS  TCP 192.0.2.1:443 ↔ 10.0.0.1:1001"));
    assert!(screen.contains("Captured 2  Missed 12"));
    let rows: Vec<_> = screen
        .lines()
        .filter(|line| line.contains("64240"))
        .collect();
    for (row, values) in rows.iter().zip([
        ["0.500000s", " 954 ", "PSH ACK", " 900 "],
        ["0.001000s", " 54 ", "SYN ", " 0 "],
    ]) {
        for value in values.iter().chain(&[" 63 ", "4000000000", "3000000000"]) {
            assert!(row.contains(value), "{value} missing in {row}");
        }
    }
    assert_eq!(rows.len(), 2);

    // A narrow terminal drops whole columns instead of cutting values.
    let narrow = feed.screen(40, 24)?.backend().to_string();
    assert!(narrow.contains("0.500000s") && narrow.contains("PSH ACK"));
    assert!(narrow.contains("DATA") && !narrow.contains("40000"));
    Ok(())
}

#[test]
fn packet_view_keeps_its_place_and_honors_pause_reset_and_escape() -> Result<()> {
    let mut feed = packet_feed()?;
    let batch = |range: std::ops::Range<u32>| -> Vec<_> {
        range.map(|id| packet(2000, 0x10, id)).collect()
    };
    feed.display
        .record_packets(&mut feed.nav, &batch(100..1200), 0);
    let screen = feed.text()?;
    assert!(screen.contains("Captured 1100  Showing the last 1000"));
    let first = |screen: &str| {
        let row = screen.lines().find(|line| line.contains("64240")).unwrap();
        row.split_whitespace().nth(5).unwrap().to_owned()
    };
    assert_eq!(first(&screen), "1199");
    feed.display.arrow(&mut feed.nav, true);
    assert_eq!(first(&feed.text()?), "1198");
    feed.display
        .record_packets(&mut feed.nav, &batch(1200..1210), 0);
    assert_eq!(first(&feed.text()?), "1198");

    feed.display.toggle_pause(Duration::from_secs(3));
    assert!(
        !feed
            .display
            .record_packets(&mut feed.nav, &batch(1300..1301), 0)
    );
    assert!(feed.text()?.contains("Captured 1110"));
    feed.display.toggle_pause(Duration::from_secs(3));
    assert!(feed.text()?.contains("Captured 1111"));

    feed.display.toggle_pause(Duration::from_secs(3));
    feed.display.reset(None, Duration::from_secs(4));
    assert!(feed.text()?.contains("Captured 0"));
    assert!(feed.display.captured_flow().is_some());

    assert!(feed.display.back(&mut feed.nav));
    assert!(feed.display.captured_flow().is_none());
    assert!(feed.text()?.contains("[C] Capture packets"));
    assert!(feed.display.back(&mut feed.nav));
    assert!(feed.nav.view(&feed.display.live) == View::FlowList);
    Ok(())
}

#[test]
fn saves_the_packets_on_the_screen_and_reports_failures() -> Result<()> {
    let mut feed = packet_feed()?;
    let directory = std::env::temp_dir().join(format!("skarn-save-{}", std::process::id()));
    feed.display.save_packets(&directory, Duration::ZERO);
    assert!(feed.text()?.contains("No packets to save yet"));

    let packets = [packet(2001, 0x02, 0), packet(2500, 0x18, 900)];
    feed.display.record_packets(&mut feed.nav, &packets, 0);
    feed.display.save_packets(&directory, Duration::ZERO);
    assert!(feed.text()?.contains("Failed to save the packets"));

    std::fs::create_dir(&directory)?;
    feed.display.toggle_pause(Duration::from_secs(3));
    feed.display.record_packets(&mut feed.nav, &packets, 0);
    feed.display.save_packets(&directory, Duration::ZERO);
    let name = "skarn-tcp-192.0.2.1_443-10.0.0.1_1001.pcap";
    let file = std::fs::read(directory.join(name));
    std::fs::remove_dir_all(&directory)?;
    // Only the two packets on the paused screen, oldest first.
    let file = file?;
    assert_eq!(file.len(), 24 + 2 * (16 + 54));
    assert_eq!(file[24..32], [2, 0, 0, 0, 0x40, 0x42, 0x0f, 0]);
    for _ in 0..2 {
        assert!(feed.text()?.contains(&format!("Saved 2 packets to {name}")));
        feed.display.toggle_pause(Duration::from_secs(3));
    }
    Ok(())
}

/// A machine with three services. Two clients use the first one, over connections with
/// different latencies, and another one has traffic but no client.
fn service_feed() -> Result<FlowFeed> {
    let mut feed = FlowFeed::new()?;
    let key = |port| crate::monitor::FlowKey {
        remote: ([10, 0, 0, 1], port).into(),
        local: ([192, 0, 2, 1], 443).into(),
        protocol: 6,
    };
    let health = |milliseconds, retransmitted| ConnectionHealth {
        rtt: Some(Duration::from_millis(milliseconds)),
        retransmitted,
        sent: 100,
    };
    feed.collector.set_owners(SocketOwners::listening(
        [
            (6, "0.0.0.0:443".parse()?, Process::new(80, "nginx")),
            (6, "192.0.2.1:443".parse()?, Process::new(80, "nginx")),
            (6, "0.0.0.0:22".parse()?, Process::new(90, "sshd")),
            (17, "0.0.0.0:53".parse()?, Process::new(70, "dnsmasq")),
        ],
        [
            (key(1001), health(12, 0)),
            (key(1002), health(3, 6)),
            (key(1003), health(400, 0)),
        ],
    ));
    feed.nav.next_tab();
    feed.sample(1, &[(1001, 1, 30), (1002, 1, 20), (1003, 1, 10)]);
    Ok(feed)
}

#[test]
fn lists_services_with_their_clients_and_health() -> Result<()> {
    let mut feed = service_feed()?;
    let screen = feed.text()?;
    assert!(screen.contains("SKARN / SERVICES  "));
    assert!(screen.contains("Overview      Flows      [Services]   [Tab]"));
    assert!(!screen.contains("[G] Group by"));
    let row = |text: &str| {
        let line = screen.lines().find(|line| line.contains(text)).unwrap();
        line.trim_matches('"')
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert_eq!(
        row("SERVICE "),
        "SERVICE CLIENTS FLOWS ▼IN ▼OUT RTT RETRANS"
    );
    assert_eq!(
        row("nginx"),
        "● TCP :443 nginx (80) 1 3 480 Kbps 0 bps 12.0 ms 2.0%"
    );
    // The ones without traffic are ordered by protocol and port.
    assert_eq!(row("sshd"), "○ TCP :22 sshd (90) 0 0 0 bps 0 bps — —");
    assert_eq!(row("dnsmasq"), "○ UDP :53 dnsmasq (70) 0 0 0 bps 0 bps — —");
    assert!(screen.find("nginx").unwrap() < screen.find("sshd").unwrap());
    assert!(screen.find("sshd").unwrap() < screen.find("dnsmasq").unwrap());
    Ok(())
}

/// A service without traffic only waits for clients, so its name must not look disabled.
#[test]
fn dims_only_the_metrics_of_a_quiet_service() -> Result<()> {
    let mut feed = service_feed()?;
    assert_eq!(feed.dimmed("nginx")?, "");
    let metrics = feed.dimmed("sshd")?;
    assert!(metrics.contains("0 bps") && metrics.contains('—'));
    assert!(!metrics.contains("sshd") && !metrics.contains('○'));

    // The highlight of a selected row has no gaps.
    feed.display.enter(&mut feed.nav);
    feed.display.arrow(&mut feed.nav, true);
    assert!(feed.highlighted()?.contains("sshd"));
    assert_eq!(feed.dimmed("sshd")?, "");
    Ok(())
}

#[test]
fn dims_the_whole_row_of_a_quiet_flow() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    let packets = [(1001, 1, 30)];
    feed.sample(1, &packets);
    assert_eq!(feed.dimmed(":1001")?, "");

    let time = Duration::from_secs(10);
    let flows = feed.collector.sample(
        Some(FlowFeed::counters(1, &packets)),
        0,
        feed.display.live.started + time,
        time,
    );
    feed.display
        .update(time, Some(Directional::default()), flows);
    let row = feed.dimmed(":1001")?;
    assert!(row.contains('◐') && row.contains(":1001") && row.contains("0 bps"));
    Ok(())
}

#[test]
fn keeps_services_in_the_list_after_their_flows_become_inactive() -> Result<()> {
    let mut feed = service_feed()?;
    let time = Duration::from_secs(60);
    let flows = feed.collector.sample(
        Some(FlowFeed::counters(1, &[(1001, 1, 30)])),
        0,
        feed.display.live.started + time,
        time,
    );
    feed.display
        .update(time, Some(Directional::default()), flows);
    // The connection is quiet but still open, so its client and latency stay.
    let screen = feed.text()?;
    let row = |name: &str| screen.lines().find(|line| line.contains(name)).unwrap();
    assert!(row("nginx").contains("○ TCP :443 nginx (80)"));
    assert!(row("nginx").contains(" 1     1 ") && row("nginx").contains("12.0 ms"));

    // The services have no other grouping, so the key keeps the open one.
    // Without traffic, SSH comes first because of its port.
    feed.display.enter(&mut feed.nav);
    feed.display.arrow(&mut feed.nav, true);
    feed.display.enter(&mut feed.nav);
    feed.nav.list_mut().next_group();
    let screen = feed.text()?;
    assert!(screen.contains("SERVICE TCP :443 nginx (80)") && screen.contains(":1001"));
    Ok(())
}

#[test]
fn filters_services_by_name_and_by_client() -> Result<()> {
    let mut feed = service_feed()?;
    for (filter, expected) in [
        ("ssh", [false, true, false]),
        ("10.0.0.1:1001 nginx", [true, false, false]),
        ("udp", [false, false, true]),
        ("missing", [false; 3]),
    ] {
        filter
            .chars()
            .for_each(|character| feed.nav.list_mut().type_filter(character));
        let screen = feed.text()?;
        let found = ["nginx (80)", "sshd (90)", "dnsmasq (70)"].map(|name| screen.contains(name));
        assert_eq!(found, expected, "{filter}");
        let none = !expected.contains(&true);
        assert_eq!(screen.contains("No services match the filter"), none);
        feed.nav.list_mut().clear_filter();
    }
    Ok(())
}

#[test]
fn each_tab_keeps_its_own_list_and_the_open_flow() -> Result<()> {
    let mut feed = service_feed()?;
    // Selects and opens the service, then its first flow.
    (0..4).for_each(|_| feed.display.enter(&mut feed.nav));
    assert!(feed.text()?.contains("SKARN / SERVICES / DETAILS"));
    feed.display.open_packets(&mut feed.nav, Duration::ZERO);
    assert!(feed.text()?.contains("SKARN / SERVICES / PACKETS"));

    feed.nav.previous_tab();
    assert!(feed.text()?.contains("SKARN / FLOWS  "));
    feed.nav.next_tab();
    assert!(feed.text()?.contains("SKARN / SERVICES / PACKETS"));

    // A flow opened in the other tab replaces this one and ends its capture.
    feed.nav.previous_tab();
    (0..2).for_each(|_| feed.display.enter(&mut feed.nav));
    assert!(feed.text()?.contains("SKARN / FLOWS / DETAILS"));
    assert!(feed.display.captured_flow().is_none());
    feed.nav.next_tab();
    let screen = feed.text()?;
    assert!(screen.contains("SKARN / SERVICES / TCP :443 nginx (80)"));
    assert!(screen.contains("SERVICE TCP :443 nginx (80)") && screen.contains(":1002"));
    assert!(feed.display.back(&mut feed.nav));
    assert!(feed.highlighted()?.contains("TCP :443 nginx (80)"));
    assert!(!feed.display.back(&mut feed.nav));
    Ok(())
}

#[test]
fn services_fit_a_narrow_terminal() -> Result<()> {
    let mut feed = service_feed()?;
    for width in [46, 50, 60, 72] {
        let screen = feed.screen(width, 20)?.backend().to_string();
        assert!(screen.contains("TCP :443"), "{screen}");
        assert!(screen.contains("[Tab]"), "{screen}");
    }
    Ok(())
}

#[test]
fn a_multicast_group_is_not_a_client() -> Result<()> {
    let mut feed = FlowFeed::new()?;
    let flow = |remote: &str| -> Result<_> {
        let key = crate::monitor::FlowKey {
            remote: remote.parse()?,
            local: "192.0.2.1:5353".parse()?,
            protocol: 17,
        };
        let stats = crate::bpf::types::skarn_flow_stats {
            first_seen: 1,
            last_seen: SECOND,
            ..Default::default()
        };
        Ok((key, stats))
    };
    feed.collector.set_owners(SocketOwners::listening(
        [(17, "192.0.2.1:5353".parse()?, Process::new(60, "avahi"))],
        [],
    ));
    feed.nav.next_tab();
    let time = Duration::from_secs(1);
    let flows = [
        flow("224.0.0.251:5353")?,
        flow("255.255.255.255:5353")?,
        flow("10.0.0.1:5353")?,
    ];
    let sample = feed.collector.sample(
        Some(flows.into()),
        0,
        feed.display.live.started + time,
        time,
    );
    feed.display
        .update(time, Some(Directional::default()), sample);
    let screen = feed.text()?;
    let row = screen.lines().find(|line| line.contains("avahi")).unwrap();
    assert!(row.contains(" 1     3 "), "{row}");
    Ok(())
}
