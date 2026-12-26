mod charts;
mod flows;
mod inspector;
mod protocols;

use std::{
    io::{IsTerminal, stdin, stdout},
    mem::MaybeUninit,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::{
    DefaultTerminal, Frame,
    layout::{Constraint, Layout},
    style::Stylize,
    text::{Line, Span},
    widgets::Paragraph,
};
use tokio::runtime::{Builder, Runtime};

use self::charts::TrafficHistory;
use self::flows::{ActivityLimits, FlowCollector, FlowList, FlowSample};
use self::inspector::Inspector;
use crate::{
    firewall::{Firewall, FlowCounters, IngressStats},
    metrics::{Collector, Snapshot, TrafficRate},
    network::{NetworkInterface, XdpMode},
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const BYTES_PER_GIB: f64 = (1_u64 << 30) as f64;
const UNAVAILABLE: &str = "—";

pub(crate) fn run(name: &str, flow_active_secs: u64, flow_idle_secs: u64) -> Result<()> {
    let flow_activity = ActivityLimits::new(flow_active_secs, flow_idle_secs)?;
    ensure!(
        stdin().is_terminal() && stdout().is_terminal(),
        "Overview requires an interactive terminal"
    );

    let runtime = Builder::new_current_thread().enable_io().build()?;
    let handle = runtime
        .block_on(async {
            let (connection, handle, _) = rtnetlink::new_connection()?;
            tokio::spawn(connection);
            Ok::<_, std::io::Error>(handle)
        })
        .context("Failed to open the Netlink socket")?;
    let index = runtime
        .block_on(NetworkInterface::read(&handle, name))?
        .index;

    let shutdown = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&shutdown);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))?;

    let mut object = MaybeUninit::uninit();
    let mut firewall = Firewall::load(&mut object)?;
    let counter = firewall.traffic_counter()?;
    let mut flow_reader = firewall.flow_reader()?;
    let started = Instant::now();
    firewall
        .attach_at(index)
        .with_context(|| format!("Failed to attach the overview XDP program to {name}"))?;
    let interface = runtime.block_on(NetworkInterface::read(&handle, name))?;
    ensure!(
        interface.index == index,
        "Interface {name} changed during XDP attachment"
    );
    let overview = Overview {
        started,
        interface: Some(interface),
        stats: Some(Snapshot::default()),
        history: TrafficHistory::default(),
        flows: Some(Rc::default()),
        flow_activity,
        inspector: None,
    };

    let mut terminal = match ratatui::try_init() {
        Ok(terminal) => terminal,
        Err(error) => {
            let _ = ratatui::try_restore();
            return Err(error).context("Failed to initialize the overview terminal");
        }
    };

    let result = run_loop(
        &mut terminal,
        name,
        &runtime,
        &handle,
        &shutdown,
        overview,
        || {
            let flows = flow_reader.read().ok();
            Ok((counter.read()?, flows))
        },
    );
    drop(terminal);
    let restored = ratatui::try_restore().context("Failed to restore the terminal");
    result.and(restored)
}

#[derive(Clone)]
struct Overview {
    started: Instant,
    interface: Option<NetworkInterface>,
    stats: Option<Snapshot>,
    history: TrafficHistory,
    flows: Option<Rc<FlowSample>>,
    flow_activity: ActivityLimits,
    inspector: Option<Inspector>,
}

/// The live data and, while paused, the frozen copy on the screen.
struct Display {
    live: Overview,
    paused: Option<(Overview, Duration)>,
}

impl Display {
    fn shown(&self) -> &Overview {
        self.paused
            .as_ref()
            .map_or(&self.live, |(overview, _)| overview)
    }

    fn update(
        &mut self,
        elapsed: Duration,
        stats: Option<Snapshot>,
        flows: Option<Rc<FlowSample>>,
    ) {
        self.live.stats = stats;
        self.live.flows = flows;
        self.live.history.record(elapsed, stats.map(Into::into));
        if let Some(inspector) = &mut self.live.inspector {
            inspector.observe(self.live.flows.as_deref(), elapsed);
        }
    }

    fn toggle_pause(&mut self, elapsed: Duration) {
        self.paused = match self.paused {
            Some(_) => None,
            None => Some((self.live.clone(), elapsed)),
        };
    }

    fn reset(&mut self, flows: Option<Rc<FlowSample>>) {
        let paused = self.paused.as_mut().map(|(overview, _)| overview);
        for overview in std::iter::once(&mut self.live).chain(paused) {
            overview.flows = overview.stats.and(flows.clone());
            overview.stats = overview.stats.map(|_| Snapshot::default());
            overview.history = TrafficHistory::default();
            if let Some(inspector) = &mut overview.inspector {
                inspector.reset(overview.flows.as_deref());
            }
        }
    }

    fn enter(&mut self, nav: &mut Navigation) {
        let Some(sample) = self.shown().flows.clone() else {
            return;
        };
        let Some(key) = nav.flows.enter(&sample) else {
            return;
        };
        let inspector = Inspector::open(&sample, key);
        if let Some((overview, _)) = &mut self.paused {
            overview.inspector.clone_from(&inspector);
        }
        self.live.inspector = inspector;
        if self.paused.is_some()
            && let Some(inspector) = &mut self.live.inspector
        {
            inspector.refresh(self.live.flows.as_deref());
        }
        nav.inspector_scroll = 0;
    }

    /// Closes the innermost view. Returns false when there is nothing to close.
    fn back(&mut self, nav: &mut Navigation) -> bool {
        if nav.help {
            nav.help = false;
            return true;
        }
        if nav.tab != Tab::Flows {
            return false;
        }
        if self.live.inspector.is_none() {
            return nav.flows.close_address();
        }
        self.live.inspector = None;
        if let Some((overview, _)) = &mut self.paused {
            overview.inspector = None;
        }
        true
    }

    fn arrow(&self, nav: &mut Navigation, down: bool) {
        let overview = self.shown();
        let scroll = if nav.help {
            &mut nav.help_scroll
        } else if nav.tab == Tab::Overview {
            &mut nav.overview_scroll
        } else if overview.inspector.is_some() {
            &mut nav.inspector_scroll
        } else {
            match &overview.flows {
                Some(sample) if down => nav.flows.select_next(sample),
                Some(sample) => nav.flows.select_previous(sample),
                None => {}
            }
            return;
        };
        *scroll = if down {
            scroll.saturating_add(1)
        } else {
            scroll.saturating_sub(1)
        };
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Overview,
    Flows,
}

#[derive(Default)]
struct Navigation {
    tab: Tab,
    flows: FlowList,
    overview_scroll: u16,
    inspector_scroll: u16,
    help: bool,
    help_scroll: u16,
}

impl Navigation {
    fn toggle_tab(&mut self) {
        self.tab = match self.tab {
            Tab::Overview => Tab::Flows,
            Tab::Flows => Tab::Overview,
        };
    }

    fn flow_list_open(&self, display: &Display) -> bool {
        !self.help && self.tab == Tab::Flows && display.shown().inspector.is_none()
    }
}

fn run_loop(
    terminal: &mut DefaultTerminal,
    name: &str,
    runtime: &Runtime,
    handle: &rtnetlink::Handle,
    shutdown: &AtomicBool,
    overview: Overview,
    mut read_stats: impl FnMut() -> Result<(IngressStats, Option<FlowCounters>)>,
) -> Result<()> {
    let started = overview.started;
    let index = overview.interface.as_ref().map(|interface| interface.index);
    let mut collector = Collector::new(IngressStats::default(), started);
    let mut flow_collector = FlowCollector::new(started, overview.flow_activity);
    let mut next_refresh = started + REFRESH_INTERVAL;
    let mut redraw = true;
    let mut display = Display {
        live: overview,
        paused: None,
    };
    let mut nav = Navigation::default();

    while !shutdown.load(Ordering::Relaxed) {
        if Instant::now() >= next_refresh {
            next_refresh = Instant::now() + REFRESH_INTERVAL;
            display.live.interface = runtime.block_on(NetworkInterface::read(handle, name)).ok();
            let (stats, flows) = match &display.live.interface {
                Some(interface) if Some(interface.index) == index => {
                    let (stats, flows) = read_stats()?;
                    let flows = flow_collector.sample(
                        flows,
                        stats.total.packets,
                        Instant::now(),
                        flows::monotonic_now()?,
                    );
                    (Some(collector.sample(stats)), flows)
                }
                _ => (None, None),
            };
            display.update(started.elapsed(), stats, flows);
            redraw |= display.paused.is_none();
        }

        if redraw {
            let paused = display.paused.is_some();
            let elapsed = match display.paused {
                Some((_, elapsed)) => elapsed,
                None => started.elapsed(),
            };
            terminal
                .draw(|frame| render(frame, name, elapsed, display.shown(), &mut nav, paused))?;
            redraw = false;
        }

        if !event::poll(next_refresh.saturating_duration_since(Instant::now()))? {
            continue;
        }

        match event::read()? {
            Event::Resize(..) => redraw = true,
            Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Esc if key.kind == KeyEventKind::Press => {
                    if !display.back(&mut nav) {
                        return Ok(());
                    }
                    redraw = true;
                }
                KeyCode::Char('q' | 'Q') => return Ok(()),
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(());
                }
                KeyCode::Char('p' | 'P') if key.kind == KeyEventKind::Press => {
                    display.toggle_pause(started.elapsed());
                    redraw = true;
                }
                KeyCode::Char('r' | 'R')
                    if key.kind == KeyEventKind::Press
                        && !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    let (baseline, flows) = read_stats()?;
                    let now = Instant::now();
                    collector.reset(baseline, now);
                    let flows = flow_collector.reset(
                        flows,
                        baseline.total.packets,
                        now,
                        flows::monotonic_now()?,
                    );
                    display.reset(flows);
                    next_refresh = now + REFRESH_INTERVAL;
                    redraw = true;
                }
                KeyCode::Char('?') if key.kind == KeyEventKind::Press => {
                    nav.help = !nav.help;
                    nav.help_scroll = 0;
                    redraw = true;
                }
                KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right
                    if !nav.help && key.kind == KeyEventKind::Press =>
                {
                    nav.toggle_tab();
                    redraw = true;
                }
                KeyCode::Char('g' | 'G')
                    if nav.flow_list_open(&display) && key.kind == KeyEventKind::Press =>
                {
                    nav.flows.next_group();
                    redraw = true;
                }
                KeyCode::Char('a' | 'A')
                    if nav.flow_list_open(&display)
                        && key.kind == KeyEventKind::Press
                        && !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    nav.flows.toggle_inactive();
                    redraw = true;
                }
                KeyCode::Enter
                    if nav.flow_list_open(&display) && key.kind == KeyEventKind::Press =>
                {
                    display.enter(&mut nav);
                    redraw = true;
                }
                KeyCode::Up | KeyCode::Down => {
                    display.arrow(&mut nav, key.code == KeyCode::Down);
                    redraw = true;
                }
                _ => {}
            },
            _ => {}
        }
    }

    Ok(())
}

fn render(
    frame: &mut Frame,
    name: &str,
    elapsed: Duration,
    overview: &Overview,
    nav: &mut Navigation,
    paused: bool,
) {
    let area = frame.area();
    if area.is_empty() {
        return;
    }

    let width = usize::from(area.width);
    let mut header = header_lines(name, elapsed, width, nav.tab);
    let mut footer = shortcut_lines(paused, width);
    let fields = if nav.help {
        Some(help_lines())
    } else if nav.tab == Tab::Overview {
        let mut fields = interface_lines(overview.interface.as_ref(), width);
        fields.extend(ingress_lines(overview.stats, width));
        fields.push(Line::default());
        fields.extend(charts::lines(&overview.history, elapsed, width));
        fields.push(Line::default());
        fields.extend(protocols::lines(overview.stats, width));
        Some(fields)
    } else {
        overview
            .inspector
            .as_ref()
            .map(|inspector| inspector.lines(elapsed, width))
    };
    // In a narrow terminal, Flows can use two lines for controls and three for a flow.
    let body_rows = fields.as_ref().map_or(6, |fields| {
        fields.iter().filter(|line| !line.spans.is_empty()).count()
    });
    let height = usize::from(area.height);
    if fields.is_some() && body_rows + header.len() + footer.len() > height {
        footer.remove(0);
    }
    let tab_spacing = height.saturating_sub(body_rows + header.len() + footer.len());
    if tab_spacing >= 1 {
        header.insert(header.len() - 1, Line::default());
    }
    if tab_spacing >= 2 {
        header.push(Line::default());
    }

    let footer_height = (footer.len() as u16).min(area.height.saturating_sub(1));
    let header_height = (header.len() as u16).min(area.height.saturating_sub(footer_height + 1));
    let [heading, body, shortcuts] = Layout::vertical([
        Constraint::Length(header_height),
        Constraint::Min(0),
        Constraint::Length(footer_height),
    ])
    .areas(area);

    frame.render_widget(Paragraph::new(header), heading);
    frame.render_widget(Paragraph::new(footer), shortcuts);

    let Some(mut fields) = fields else {
        flows::render(frame, body, overview.flows.as_deref(), &mut nav.flows);
        return;
    };

    let mut excess = fields.len().saturating_sub(usize::from(body.height));
    fields.retain(|line| {
        if excess > 0 && line.spans.is_empty() {
            excess -= 1;
            return false;
        }
        true
    });
    let scroll = if nav.help {
        &mut nav.help_scroll
    } else if nav.tab == Tab::Overview {
        &mut nav.overview_scroll
    } else {
        &mut nav.inspector_scroll
    };
    *scroll =
        usize::from(*scroll).min(fields.len().saturating_sub(usize::from(body.height))) as u16;
    frame.render_widget(Paragraph::new(fields).scroll((*scroll, 0)), body);
}

fn shortcut_lines(paused: bool, width: usize) -> Vec<Line<'static>> {
    let pause = if paused { "[P] Resume" } else { "[P] Pause" };
    let full = format!("[Q] Quit  {pause}  [R] Reset stats  [?] Help");
    let mut lines = vec![Line::from("-".repeat(width)).dim()];
    if full.len() <= width {
        lines.push(Line::from(full));
    } else {
        lines.extend([
            Line::from(format!("[Q] Quit  {pause}")),
            Line::from("[R] Reset stats  [?] Help"),
        ]);
    }
    lines
}

fn help_lines() -> Vec<Line<'static>> {
    vec![
        Line::from("HELP").bold(),
        Line::from("[Q] Quit the overview"),
        Line::from("[P] Pause or resume the display"),
        Line::from("[R] Reset stats and clear the graphs"),
        Line::from("[Tab] or [←] [→] Switch tabs"),
        Line::from("[G] Change the grouping in Flows"),
        Line::from("[A] Show or hide inactive flows"),
        Line::from("[Enter] Select, then open an address or flow"),
        Line::from("[Esc] Go back, or quit from a tab"),
        Line::from("[?] or [Esc] Close help"),
        Line::from("[↑] [↓] Select a flow or scroll"),
        Line::default(),
        Line::from("SHARE is the percentage of all packets"),
        Line::from("in the latest sample."),
        Line::from("FLOWS counts entries included by the filter."),
        Line::from("A flow's peak and graphs start when it is opened."),
    ]
}

fn header_lines(name: &str, elapsed: Duration, width: usize, tab: Tab) -> Vec<Line<'static>> {
    let seconds = elapsed.as_secs();
    let time = format!(
        "{name} | {:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    );
    let title = "SKARN / OVERVIEW";
    let mut lines = if width > title.len() + time.chars().count() {
        let gap = width - title.len() - time.chars().count();
        vec![Line::from(vec![
            title.bold(),
            " ".repeat(gap).into(),
            time.into(),
        ])]
    } else {
        vec![Line::from(title).bold(), Line::from(time)]
    };

    lines.push(Line::from("-".repeat(width)).dim());
    lines.push(Line::from(vec![
        option_label("Overview", tab == Tab::Overview),
        "      ".into(),
        option_label("Flows", tab == Tab::Flows),
        "   [Tab]".dim(),
    ]));
    lines
}

fn option_label(label: &'static str, selected: bool) -> Span<'static> {
    if selected {
        format!("[{label}]").cyan().bold()
    } else {
        label.into()
    }
}

fn interface_lines(interface: Option<&NetworkInterface>, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from("INTERFACE").bold()];

    let addresses = interface.and_then(|i| i.ipv4_addresses.as_deref());
    let first_address = match addresses {
        Some([(ip, prefix), ..]) => format!("{ip}/{prefix}"),
        Some([]) => "None".to_owned(),
        None => UNAVAILABLE.to_owned(),
    };
    let mtu = interface
        .and_then(|i| i.mtu)
        .map_or_else(|| UNAVAILABLE.to_owned(), |mtu| mtu.to_string());
    let state = match interface {
        Some(i) if i.is_up => "UP",
        Some(_) => "DOWN",
        None => UNAVAILABLE,
    };
    let xdp = match interface.and_then(|i| i.xdp) {
        Some(XdpMode::Native) => "Native",
        Some(XdpMode::Generic) => "Generic",
        Some(XdpMode::Offload) => "Offload",
        Some(XdpMode::Detached) => "Detached",
        Some(XdpMode::Multiple) => "Multiple",
        None => UNAVAILABLE,
    };

    let address_row = format!("Address    {first_address:<18}  MTU     {mtu}");
    let state_row = format!("State      {state:<18}  XDP     {xdp}");
    let columns_fit = address_row.chars().count().max(state_row.chars().count()) <= width;
    if columns_fit {
        lines.push(Line::from(address_row));
    } else {
        lines.push(Line::from(format!("Address    {first_address}")));
    }

    if let Some([_, rest @ ..]) = addresses {
        lines.extend(
            rest.iter()
                .map(|(ip, prefix)| Line::from(format!("           {ip}/{prefix}"))),
        );
    }

    if columns_fit {
        lines.push(Line::from(state_row));
    } else {
        lines.extend([
            Line::from(format!("MTU        {mtu}")),
            Line::from(format!("State      {state}")),
            Line::from(format!("XDP        {xdp}")),
        ]);
    }
    lines.push(Line::default());
    lines
}

fn ingress_lines(stats: Option<Snapshot>, width: usize) -> [Line<'static>; 5] {
    let rate_values = |rate: Option<TrafficRate>| match rate {
        Some(TrafficRate { mbps, pps }) => (format!("{mbps:.2} Mbps"), format!("{pps:.0} pps")),
        None => (format!("{UNAVAILABLE} Mbps"), format!("{UNAVAILABLE} pps")),
    };
    let totals = match stats {
        Some(stats) => (
            format!("{:.6} GiB", stats.bytes as f64 / BYTES_PER_GIB),
            format!("{} packets", stats.packets),
        ),
        None => (
            format!("{UNAVAILABLE} GiB"),
            format!("{UNAVAILABLE} packets"),
        ),
    };
    let rows = [
        ("Current", rate_values(stats.map(|stats| stats.current))),
        ("Average", rate_values(stats.map(|stats| stats.average))),
        ("Peak", rate_values(stats.map(|stats| stats.peak))),
        ("Total", totals),
    ];
    let left_width = rows
        .iter()
        .map(|(_, (left, _))| left.chars().count())
        .max()
        .unwrap_or(0);
    let [current, average, peak, total] = rows.map(|(label, (left, right))| {
        let row = format!("{label:<11}{left:<left_width$}    {right}");
        if row.chars().count() > width {
            return Line::from(format!("{label} {left} {right}"));
        }
        Line::from(row)
    });

    [Line::from("INGRESS").bold(), current, average, peak, total]
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use ratatui::{Terminal, backend::TestBackend};

    use super::*;
    use crate::metrics::{ProtocolRate, ProtocolRates};

    #[test]
    fn updates_ingress_below_the_interface_and_displays_multiple_addresses() -> Result<()> {
        let interface = NetworkInterface {
            index: 2,
            ipv4_addresses: Some(vec![
                (Ipv4Addr::new(192, 0, 2, 1), 24),
                (Ipv4Addr::new(198, 51, 100, 1), 24),
            ]),
            mtu: Some(1500),
            is_up: true,
            xdp: Some(XdpMode::Native),
        };
        let mut overview = Overview {
            started: Instant::now(),
            interface: Some(interface),
            stats: Some(Snapshot::default()),
            history: TrafficHistory::default(),
            flows: Some(Rc::default()),
            flow_activity: ActivityLimits::new(5, 30)?,
            inspector: None,
        };
        let mut terminal = Terminal::new(TestBackend::new(64, 14))?;
        let mut nav = Navigation::default();

        terminal.draw(|frame| render(frame, "eth0", Duration::ZERO, &overview, &mut nav, false))?;
        let first = terminal.backend().to_string();
        assert!(first.contains("0.00 Mbps"));
        assert!(first.contains("0.000000 GiB    0 packets"));

        overview.stats = Some(Snapshot {
            packets: 13,
            bytes: 1 << 30,
            interval_packets: 3,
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
                    traffic: TrafficRate {
                        mbps: 2.0,
                        pps: 3.0,
                    },
                    share: 25.0,
                },
                ..ProtocolRates::default()
            },
        });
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
        assert!(second.contains("192.0.2.1/24"));
        assert!(second.contains("198.51.100.1/24"));
        assert!(second.contains("MTU     1500"));
        assert!(second.contains("XDP     Native"));
        assert!(second.find("INTERFACE").unwrap() < second.find("INGRESS").unwrap());
        for values in [
            ["Current", "8.00 Mbps", "3 pps"],
            ["Average", "4.00 Mbps", "6 pps"],
            ["Peak", "10.00 Mbps", "9 pps"],
            ["Total", "1.000000 GiB", "13 packets"],
        ] {
            assert!(
                second
                    .lines()
                    .any(|row| values.iter().all(|value| row.contains(value)))
            );
        }

        terminal.backend_mut().resize(80, 24);
        for (second, mbps, packets) in [(1, 0.0, 0), (2, 1000.0, 20), (3, 0.0, 4)] {
            overview.history.record(
                Duration::from_secs(second),
                Some(charts::TrafficSample { mbps, packets }),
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
        let ingress = dashboard.find("INGRESS").unwrap();
        let bandwidth = dashboard.find("BANDWIDTH").unwrap();
        let packets = dashboard.find("PACKETS").unwrap();
        assert!(ingress < bandwidth && bandwidth < packets);
        assert_eq!(dashboard.matches("Last 60s").count(), 2);
        assert!(dashboard.contains("1G ┤"));
        assert!(dashboard.contains("╭╮"));
        assert!(dashboard.contains("█▂"));
        let protocols = dashboard.find("PROTOCOL").unwrap();
        let footer = dashboard.find("[Q] Quit").unwrap();
        assert!(packets < protocols && protocols < footer);
        assert!(
            dashboard.lines().any(|row| row.contains("TCP")
                && row.contains("2.00 Mbps")
                && row.contains("25.0%"))
        );
        assert!(dashboard.contains("UDP"));
        assert!(dashboard.contains("ICMP"));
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
                        crate::firewall::FlowKey {
                            source: "10.0.0.250:40000".parse()?,
                            destination: "192.0.2.1:443".parse()?,
                            protocol: 6,
                        },
                        crate::bpf::types::skarn_flow_stats {
                            packets: 8_421,
                            bytes: 5_288_750,
                            first_seen: 1,
                            last_seen: sampled_at.as_nanos() as u64,
                        },
                    ),
                    (
                        crate::firewall::FlowKey {
                            source: "10.0.0.99:41000".parse()?,
                            destination: "192.0.2.99:443".parse()?,
                            protocol: 17,
                        },
                        crate::bpf::types::skarn_flow_stats {
                            packets: 1,
                            bytes: 64,
                            first_seen: 1,
                            last_seen: 1,
                        },
                    ),
                ]
                .into(),
            ),
            16_163,
            started + Duration::from_secs(1),
            sampled_at,
        );
        let overview = Overview {
            started,
            interface: None,
            stats: None,
            history: TrafficHistory::default(),
            flows,
            flow_activity,
            inspector: None,
        };
        let mut terminal = Terminal::new(TestBackend::new(80, 16))?;
        let mut nav = Navigation::default();
        nav.toggle_tab();
        for (selected, column, address) in [
            ("[Source]", "SOURCE", "10.0.0.250"),
            ("[Destination]", "DESTINATION", "192.0.2.1"),
            ("[Flow]", "FLOW", "TCP 10.0.0.250:40000"),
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
                [column, "FLOWS", "Mbps", "PPS", "SHARE", "STATE"]
                    .iter()
                    .all(|field| line.contains(field))
            }));
            assert!(screen.lines().any(|line| {
                [address, "42.31", "8421", "52.1%", "ACTIVE"]
                    .iter()
                    .all(|field| line.contains(field))
            }));
            nav.flows.next_group();
        }
        assert!(terminal.backend().to_string().contains("192.0.2.1:443"));
        nav.flows.toggle_inactive();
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
        assert!(
            screen
                .lines()
                .any(|line| line.contains("10.0.0.99") && line.contains("INACTIVE"))
        );
        Ok(())
    }

    #[test]
    fn marks_metrics_unavailable_when_the_interface_is_unavailable() {
        let [_, current, _, _, total] = ingress_lines(None, 64);
        assert!(current.to_string().contains("— Mbps"));
        assert!(current.to_string().contains("— pps"));
        assert!(total.to_string().contains("— GiB"));
        assert!(total.to_string().contains("— packets"));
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
            nav.toggle_tab();
            nav.flows.next_group();
            nav.flows.next_group();
            Ok(Self {
                collector: FlowCollector::new(started, flow_activity),
                display: Display {
                    live: Overview {
                        started,
                        interface: None,
                        stats: Some(Snapshot::default()),
                        history: TrafficHistory::default(),
                        flows: None,
                        flow_activity,
                        inspector: None,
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
                        crate::firewall::FlowKey {
                            source: std::net::SocketAddrV4::new([10, 0, 0, 1].into(), port),
                            destination: std::net::SocketAddrV4::new([192, 0, 2, 1].into(), 443),
                            protocol: 6,
                        },
                        crate::bpf::types::skarn_flow_stats {
                            packets,
                            bytes: packets * 1000,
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
            self.display.update(time, Some(Snapshot::default()), flows);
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
                .filter(|cell| cell.modifier.contains(ratatui::style::Modifier::REVERSED))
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
            "TCP 10.0.0.1:1001 → 192.0.2.1:443  ACTIVE",
            "Packets      3000",
            "2.86 MiB",
            "1000 B",
            "Current   16.00 Mbps  2000 pps",
            "Average   24.00 Mbps  3000 pps",
            "Peak      16.00 Mbps  2000 pps",
            "Share     100.0%",
            "BANDWIDTH",
            "20M ┤",
        ] {
            assert!(screen.contains(value), "{value} missing in\n{screen}");
        }

        feed.sample(4, &[(2000, 3, 5)]);
        let screen = feed.text()?;
        assert!(screen.contains("EVICTED") && screen.contains("Packets      3000"));
        assert!(screen.contains("Last seen    2s ago") && screen.contains("Current   —"));

        feed.sample(5, &[(1001, 5, 7)]);
        let screen = feed.text()?;
        assert!(screen.contains("ACTIVE") && screen.contains("Packets      7 "));
        assert!(screen.contains("First seen   0s ago"));
        // The new instance does not inherit the old peak or graph.
        assert!(screen.contains("Peak      0.06 Mbps  7 pps"));
        assert!(!screen.contains("20M ┤"));

        feed.display.update(Duration::from_secs(6), None, None);
        let screen = feed.text()?;
        assert!(screen.contains("UNAVAILABLE") && screen.contains("Packets      7 "));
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
        assert!(feed.text()?.contains("Packets      1000"));
        feed.display.toggle_pause(Duration::from_secs(2));
        assert!(feed.text()?.contains("Packets      3000"));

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
            "TCP 10.0.0.1:1001",
            "→ 192.0.2.1:443",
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
        feed.display.reset(flows);
        for _ in 0..2 {
            let screen = feed.text()?;
            assert!(screen.contains("Packets      4000"));
            assert!(screen.contains("Current   0.00 Mbps  0 pps"));
            assert!(screen.contains("Peak      0.00 Mbps  0 pps"));
            assert!(!screen.contains('─') && !screen.contains('█'));
            feed.display.toggle_pause(time);
        }
        Ok(())
    }

    #[test]
    fn opens_an_address_and_returns_to_it() -> Result<()> {
        let mut feed = FlowFeed::new()?;
        feed.nav.flows.next_group();
        let time = Duration::from_secs(1);
        let mut counters = FlowFeed::counters(1, &[(1001, 1, 30), (1002, 1, 20)]);
        let other = crate::firewall::FlowKey {
            source: "10.0.0.2:5000".parse()?,
            destination: "192.0.2.1:443".parse()?,
            protocol: 17,
        };
        let stats = *counters.values().next().unwrap();
        counters.insert(
            other,
            crate::bpf::types::skarn_flow_stats { bytes: 1, ..stats },
        );
        let now = feed.display.live.started + time;
        let flows = feed.collector.sample(Some(counters), 0, now, time);
        feed.display.update(time, Some(Snapshot::default()), flows);

        feed.display.enter(&mut feed.nav);
        assert!(feed.highlighted()?.contains("10.0.0.1 "));
        feed.display.enter(&mut feed.nav);
        let screen = feed.text()?;
        assert!(screen.contains("SOURCE 10.0.0.1  [Esc] Back"));
        assert!(screen.contains(":1001") && screen.contains(":1002"));
        assert!(!screen.contains("10.0.0.2"));

        feed.display.arrow(&mut feed.nav, true);
        feed.display.arrow(&mut feed.nav, true);
        feed.display.enter(&mut feed.nav);
        assert!(feed.text()?.contains("FLOW  TCP 10.0.0.1:1002"));

        assert!(feed.display.back(&mut feed.nav));
        assert!(feed.highlighted()?.contains(":1002"));
        assert!(feed.display.back(&mut feed.nav));
        assert!(feed.highlighted()?.contains("10.0.0.1 "));
        assert!(feed.text()?.contains("[Source]"));

        // The same filter works from the destination group.
        feed.nav.flows.next_group();
        feed.display.enter(&mut feed.nav);
        feed.display.enter(&mut feed.nav);
        let screen = feed.text()?;
        assert!(screen.contains("DESTINATION 192.0.2.1  [Esc] Back"));
        assert!(screen.contains(":1001") && screen.contains("10.0.0.2:5000"));
        Ok(())
    }
}
