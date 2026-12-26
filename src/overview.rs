mod capture;
mod charts;
mod flows;
mod inspector;
mod theme;
mod traffic;

use std::{
    io::{IsTerminal, stdin, stdout},
    mem::MaybeUninit,
    path::Path,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::{
    DefaultTerminal, Frame,
    layout::{Constraint, Layout},
    style::{Style, Stylize},
    text::{Line, Span},
    widgets::Paragraph,
};
use tokio::runtime::Builder;

use self::capture::{PacketLog, wrap};
use self::charts::TrafficHistory;
use self::flows::{ActivityLimits, FlowCollector, FlowList, FlowSample};
use self::inspector::Inspector;
use crate::{
    metrics::{Collector, Snapshot},
    monitor::{
        Capture, Direction, Directional, FlowCounters, FlowKey, InterfaceStats, Monitor, Packet,
    },
    network::{NetworkInterface, XdpMode},
    pcap,
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const CAPTURE_INTERVAL: Duration = Duration::from_millis(250);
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
    let read_interface = || runtime.block_on(NetworkInterface::read(&handle, name));
    let index = read_interface()?.index;

    let shutdown = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&shutdown);
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))?;

    let mut object = MaybeUninit::uninit();
    let mut monitor = Monitor::load(&mut object)?;
    let counter = monitor.traffic_counter()?;
    let mut flow_reader = monitor.flow_reader()?;
    let capture = monitor.capture()?;
    let started = Instant::now();
    if let Err(error) = monitor.attach_ingress(index) {
        ensure!(
            !read_interface()?.has_xdp(),
            "Another XDP program is already attached to {name}. Stop it before running Skarn."
        );
        return Err(error.context(format!("Failed to attach the XDP program to {name}")));
    }
    // Incoming traffic is still useful on a kernel that cannot show the rest.
    let egress_error = monitor
        .attach_egress(index)
        .err()
        .map(|error| error.to_string());
    let interface = read_interface()?;
    ensure!(
        interface.index == index,
        "Interface {name} changed during XDP attachment"
    );
    let overview = Overview {
        started,
        interface: Some(interface),
        egress_error,
        stats: Some(Directional::default()),
        history: Directional::default(),
        flows: Some(Rc::default()),
        flow_activity,
        inspector: None,
        packets: None,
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
        &shutdown,
        overview,
        || read_interface().ok(),
        || {
            let flows = flow_reader.read().ok();
            Ok((counter.read()?, flows))
        },
        capture,
    );
    drop(terminal);
    let restored = ratatui::try_restore().context("Failed to restore the terminal");
    result.and(restored)
}

#[derive(Clone)]
struct Overview {
    started: Instant,
    interface: Option<NetworkInterface>,
    /// Why outgoing traffic is not visible.
    egress_error: Option<String>,
    stats: Option<Directional<Snapshot>>,
    history: Directional<TrafficHistory>,
    flows: Option<Rc<FlowSample>>,
    flow_activity: ActivityLimits,
    inspector: Option<Inspector>,
    packets: Option<PacketLog>,
}

impl Overview {
    fn directions(&self) -> &'static [Direction] {
        match self.egress_error {
            None => &Direction::BOTH,
            Some(_) => &[Direction::Ingress],
        }
    }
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
        stats: Option<Directional<Snapshot>>,
        flows: Option<Rc<FlowSample>>,
    ) {
        self.live.stats = stats;
        self.live.flows = flows;
        let samples = stats.map(|stats| Directional::from_fn(|direction| stats[direction].into()));
        TrafficHistory::record_both(&mut self.live.history, elapsed, samples);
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

    fn reset(&mut self, flows: Option<Rc<FlowSample>>, now: Duration) {
        let paused = self.paused.as_mut().map(|(overview, _)| overview);
        for overview in std::iter::once(&mut self.live).chain(paused) {
            overview.flows = overview.stats.and(flows.clone());
            overview.stats = overview.stats.map(|_| Directional::default());
            overview.history = Directional::default();
            if let Some(inspector) = &mut overview.inspector {
                inspector.reset(overview.flows.as_deref());
            }
            if let Some(packets) = &mut overview.packets {
                *packets = PacketLog::new(packets.flow(), now);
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

    /// Opens the packets of the inspected flow. A capture is always live, so this ends a pause.
    fn open_packets(&mut self, nav: &mut Navigation, now: Duration) {
        self.paused = None;
        self.live.packets = self
            .live
            .inspector
            .as_ref()
            .map(|inspector| PacketLog::new(inspector.flow(), now));
        nav.packet_scroll = 0;
    }

    fn captured_flow(&self) -> Option<FlowKey> {
        self.live.packets.as_ref().map(PacketLog::flow)
    }

    /// Returns whether the screen needs to be drawn again.
    fn record_packets(&mut self, nav: &mut Navigation, packets: &[Packet], missed: u64) -> bool {
        let Some(log) = &mut self.live.packets else {
            return false;
        };
        let changed = log.record(packets, missed) && self.paused.is_none();
        if changed && nav.packet_scroll > 0 {
            // Keep the same packets in view while new ones arrive at the top.
            nav.packet_scroll += packets.len();
        }
        changed
    }

    /// Saves the packets on the screen. A failure is shown there and does not end the session.
    fn save_packets(&mut self, directory: &Path, clock_offset: Duration) {
        let Some(log) = &self.shown().packets else {
            return;
        };
        let (text, success) = if log.is_empty() {
            ("No packets to save yet".to_owned(), false)
        } else {
            match pcap::save(directory, log.flow(), log.packets(), clock_offset) {
                Ok(name) => (
                    format!("Saved {} packets to {name}", log.packet_count()),
                    true,
                ),
                Err(error) => (format!("Failed to save the packets: {error}"), false),
            }
        };
        let paused = self.paused.as_mut().map(|(overview, _)| overview);
        for overview in std::iter::once(&mut self.live).chain(paused) {
            if let Some(log) = &mut overview.packets {
                log.set_notice(text.clone(), success);
            }
        }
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
        let closes_packets = self.live.packets.is_some();
        let paused = self.paused.as_mut().map(|(overview, _)| overview);
        for overview in std::iter::once(&mut self.live).chain(paused) {
            if closes_packets {
                overview.packets = None;
            } else {
                overview.inspector = None;
            }
        }
        true
    }

    fn arrow(&self, nav: &mut Navigation, down: bool) {
        let overview = self.shown();
        let scroll = if nav.help {
            &mut nav.help_scroll
        } else if nav.tab == Tab::Overview {
            &mut nav.overview_scroll
        } else if overview.packets.is_some() {
            nav.packet_scroll = if down {
                nav.packet_scroll.saturating_add(1)
            } else {
                nav.packet_scroll.saturating_sub(1)
            };
            return;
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
    packet_scroll: usize,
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

    fn packets_open(&self, display: &Display) -> bool {
        !self.help && self.tab == Tab::Flows && display.shown().packets.is_some()
    }

    fn inspector_open(&self, display: &Display) -> bool {
        let overview = display.shown();
        !self.help
            && self.tab == Tab::Flows
            && overview.inspector.is_some()
            && overview.packets.is_none()
    }

    fn flow_list_open(&self, display: &Display) -> bool {
        !self.help && self.tab == Tab::Flows && display.shown().inspector.is_none()
    }
}

fn run_loop(
    terminal: &mut DefaultTerminal,
    name: &str,
    shutdown: &AtomicBool,
    overview: Overview,
    mut read_interface: impl FnMut() -> Option<NetworkInterface>,
    mut read_stats: impl FnMut() -> Result<(Directional<InterfaceStats>, Option<FlowCounters>)>,
    mut capture: Capture,
) -> Result<()> {
    let started = overview.started;
    let index = overview.interface.as_ref().map(|interface| interface.index);
    let mut collectors =
        Directional::from_fn(|_| Collector::new(InterfaceStats::default(), started));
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
            display.live.interface = read_interface();
            let (stats, flows) = match &display.live.interface {
                Some(interface) if Some(interface.index) == index => {
                    let (stats, flows) = read_stats()?;
                    let flows = flow_collector.sample(
                        flows,
                        total_packets(&stats),
                        Instant::now(),
                        flows::monotonic_now()?,
                    );
                    let stats = Directional::from_fn(|direction| {
                        collectors[direction].sample(stats[direction])
                    });
                    (Some(stats), flows)
                }
                _ => (None, None),
            };
            display.update(started.elapsed(), stats, flows);
            redraw |= display.paused.is_none();
        }

        if display.captured_flow() != capture.flow() {
            capture.select(display.captured_flow())?;
        }
        if capture.flow().is_some() {
            let (packets, missed) = capture.read()?;
            redraw |= display.record_packets(&mut nav, &packets, missed);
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

        let mut timeout = next_refresh.saturating_duration_since(Instant::now());
        if capture.flow().is_some() {
            timeout = timeout.min(CAPTURE_INTERVAL);
        }
        if !event::poll(timeout)? {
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
                    for direction in Direction::BOTH {
                        collectors[direction].reset(baseline[direction], now);
                    }
                    let monotonic_now = flows::monotonic_now()?;
                    let flows =
                        flow_collector.reset(flows, total_packets(&baseline), now, monotonic_now);
                    display.reset(flows, monotonic_now);
                    capture.select(display.captured_flow())?;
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
                KeyCode::Char('c' | 'C')
                    if nav.inspector_open(&display)
                        && key.kind == KeyEventKind::Press
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    display.open_packets(&mut nav, flows::monotonic_now()?);
                    redraw = true;
                }
                KeyCode::Char('s' | 'S')
                    if nav.packets_open(&display)
                        && key.kind == KeyEventKind::Press
                        && !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    let wall_clock = SystemTime::now().duration_since(UNIX_EPOCH)?;
                    let clock_offset = wall_clock.saturating_sub(flows::monotonic_now()?);
                    display.save_packets(Path::new("."), clock_offset);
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

fn total_packets(stats: &Directional<InterfaceStats>) -> u64 {
    stats.ingress.total.packets + stats.egress.total.packets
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
    let directions = overview.directions();
    let mut header = header_lines(name, elapsed, width, nav.tab, paused);
    let mut footer = shortcut_lines(paused, width);
    let fields = if nav.help {
        Some(help_lines())
    } else if nav.tab == Tab::Overview {
        let mut fields = interface_lines(overview.interface.as_ref(), width);
        if let Some(error) = &overview.egress_error {
            fields.pop();
            let notice = format!("Outgoing traffic is not visible: {error}");
            fields.extend(
                wrap(&notice, width)
                    .into_iter()
                    .map(|line| Line::from(line.fg(theme::WARNING))),
            );
            fields.push(Line::default());
        }
        fields.extend(traffic::interface_lines(overview.stats, directions, width));
        fields.push(Line::default());
        fields.extend(charts::lines(&overview.history, directions, elapsed, width));
        fields.push(Line::default());
        fields.extend(traffic::protocol_lines(overview.stats, directions, width));
        Some(fields)
    } else if overview.packets.is_some() {
        None
    } else {
        overview
            .inspector
            .as_ref()
            .map(|inspector| inspector.lines(directions, elapsed, width))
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
        match &overview.packets {
            Some(packets) => packets.render(frame, body, &mut nav.packet_scroll),
            None => flows::render(
                frame,
                body,
                overview.flows.as_deref(),
                &mut nav.flows,
                directions,
            ),
        }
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
    let dim = Style::new().dim();
    let mut quit = theme::shortcuts("[Q] Quit  ", dim);
    quit.extend(theme::shortcuts(
        pause,
        if paused {
            Style::new().fg(theme::WARNING)
        } else {
            dim
        },
    ));
    let other = theme::shortcuts("[R] Reset stats  [?] Help", dim);
    let mut full = Line::from(quit.clone());
    full.push_span("  ");
    full.extend(other.clone());
    let mut lines = vec![Line::from("-".repeat(width)).dim()];
    if full.width() <= width {
        lines.push(full);
    } else {
        lines.extend([Line::from(quit), Line::from(other)]);
    }
    lines
}

fn help_lines() -> Vec<Line<'static>> {
    let key = |text| Line::from(theme::shortcuts(text, Style::new()));
    vec![
        Line::from(theme::section("HELP")),
        key("[Q] Quit the overview"),
        key("[P] Pause or resume the display"),
        key("[R] Reset stats and clear the graphs"),
        key("[Tab] or [←] [→] Switch tabs"),
        key("[G] Change the grouping in Flows"),
        key("[A] Show or hide inactive flows"),
        key("[Enter] Select, then open an address or flow"),
        key("[C] Capture packet headers of the open flow"),
        key("[S] Save captured headers in the current directory"),
        key("[Esc] Go back, or quit from a tab"),
        key("[?] or [Esc] Close help"),
        key("[↑] [↓] Select a flow or scroll"),
        Line::default(),
        Line::from("SHARE is the percentage of all packets").dim(),
        Line::from("in the latest sample.").dim(),
        Line::from("OTHER is ARP and any protocol without a row.").dim(),
        Line::from("FLOWS counts entries included by the filter.").dim(),
        Line::from("REMOTE and LOCAL are the ends of a flow, seen from here.").dim(),
        Line::from("A captured OUT packet can be split by the network card.").dim(),
        Line::from("A flow's peak and graphs start when it is opened.").dim(),
    ]
}

fn header_lines(
    name: &str,
    elapsed: Duration,
    width: usize,
    tab: Tab,
    paused: bool,
) -> Vec<Line<'static>> {
    let seconds = elapsed.as_secs();
    let time = format!(
        "{name} | {:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    );
    let title = "SKARN / OVERVIEW";
    // The clock stops while the display is paused.
    let time = if paused {
        time.fg(theme::WARNING).bold()
    } else {
        time.into()
    };
    let title_width = title.len() + time.width();
    let title = theme::section(title);
    let mut lines = if width > title_width {
        let gap = width - title_width;
        vec![Line::from(vec![title, " ".repeat(gap).into(), time])]
    } else {
        vec![Line::from(title), Line::from(time)]
    };

    lines.push(Line::from("-".repeat(width)).dim());
    lines.push(Line::from(vec![
        tab_label("Overview", tab == Tab::Overview),
        "      ".into(),
        tab_label("Flows", tab == Tab::Flows),
        "   ".into(),
        "[Tab]".fg(theme::ACCENT),
    ]));
    lines
}

fn tab_label(label: &'static str, selected: bool) -> Span<'static> {
    let span = option_label(label, selected);
    if selected { span.reversed() } else { span }
}

fn option_label(label: &'static str, selected: bool) -> Span<'static> {
    if selected {
        format!("[{label}]").fg(theme::ACCENT).bold()
    } else {
        label.into()
    }
}

fn interface_lines(interface: Option<&NetworkInterface>, width: usize) -> Vec<Line<'static>> {
    let state = match interface {
        Some(i) if i.is_up => "UP".fg(theme::GOOD),
        Some(_) => "DOWN".fg(theme::BAD),
        None => UNAVAILABLE.into(),
    };
    let mtu: Span = interface
        .and_then(|i| i.mtu)
        .map_or_else(|| UNAVAILABLE.into(), |mtu| mtu.to_string().into());
    let xdp = match interface.and_then(|i| i.xdp) {
        Some(XdpMode::Native) => "Native".fg(theme::GOOD),
        // Works, but runs after the kernel has allocated the packet buffer.
        Some(XdpMode::Generic) => "Generic".fg(theme::WARNING),
        Some(XdpMode::Offload) => "Offload".fg(theme::GOOD),
        Some(XdpMode::Detached) => "Detached".fg(theme::BAD),
        Some(XdpMode::Multiple) => "Multiple".fg(theme::WARNING),
        None => UNAVAILABLE.into(),
    };
    let heading = Line::from(vec![
        theme::section("INTERFACE"),
        "  ".into(),
        state.clone(),
        "  MTU ".dim(),
        mtu.clone(),
        "  XDP ".dim(),
        xdp.clone(),
    ]);
    let mut lines = if heading.width() <= width {
        vec![heading]
    } else {
        let field = |label: &str, value| Line::from(vec![format!("{label:<11}").dim(), value]);
        vec![
            Line::from(theme::section("INTERFACE")),
            field("State", state),
            field("MTU", mtu),
            field("XDP", xdp),
        ]
    };

    let addresses = match interface.and_then(|i| i.addresses.as_deref()) {
        Some([]) => vec!["None".to_owned()],
        Some(addresses) => addresses
            .iter()
            .map(|(ip, prefix)| format!("{ip}/{prefix}"))
            .collect(),
        None => vec![UNAVAILABLE.to_owned()],
    };
    let mut row = Line::from(format!("{:<11}", "Address").dim());
    for (index, address) in addresses.into_iter().enumerate() {
        if index > 0 {
            if row.width() + 2 + address.len() <= width {
                row.push_span("  ");
            } else {
                lines.push(std::mem::replace(&mut row, Line::from(" ".repeat(11))));
            }
        }
        row.push_span(address);
    }
    lines.extend([row, Line::default()]);
    lines
}

fn format_bytes(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    if unit == "B" {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {unit}")
    }
}

#[cfg(test)]
mod tests {
    use ratatui::{Terminal, backend::TestBackend};

    use super::*;
    use crate::{
        metrics::{ProtocolRate, ProtocolRates, TrafficRate},
        monitor::TrafficStats,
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
            xdp: Some(XdpMode::Native),
        };
        let mut overview = Overview {
            started: Instant::now(),
            interface: Some(interface),
            egress_error: None,
            stats: Some(Directional::default()),
            history: Directional::default(),
            flows: Some(Rc::default()),
            flow_activity: ActivityLimits::new(5, 30)?,
            inspector: None,
            packets: None,
        };
        let mut terminal = Terminal::new(TestBackend::new(64, 14))?;
        let mut nav = Navigation::default();

        terminal.draw(|frame| render(frame, "eth0", Duration::ZERO, &overview, &mut nav, false))?;
        let first = terminal.backend().to_string();
        assert!(first.contains("0.00 Mbps"));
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
        assert!(second.contains("INTERFACE  UP  MTU 1500  XDP Native"));
        // An address moves to the next line when it does not fit.
        assert!(second.contains("Address    192.0.2.1/24  "));
        assert!(second.contains("           2001:db8:65a1:4f2a:8d3c:1f2e:9b7a:c4d1/64  "));
        assert!(second.contains("fe80::1/64"));
        assert!(second.find("INTERFACE").unwrap() < second.find("TRAFFIC").unwrap());
        for values in [
            ["Current", "8.00 Mbps", "0.50 Mbps"],
            ["Average", "4.00 Mbps", "6 pps"],
            ["Peak", "10.00 Mbps", "9 pps"],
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
        assert_eq!(dashboard.matches("Last 60s").count(), 4);
        assert!(dashboard.matches("1G ┤").count() == 2);
        assert!(dashboard.contains("╭"));
        assert!(dashboard.contains("█"));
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
        assert!(dashboard.contains("OTHER"));
        assert!(dashboard.contains("[Overview]      Flows"));
        assert!(dashboard.contains("[Q] Quit  [P] Pause  [R] Reset stats  [?] Help"));

        // Without egress, only the incoming side and the reason are shown.
        overview.egress_error = Some("it needs Linux 6.6 or later".to_owned());
        terminal.draw(|frame| render(frame, "eth0", Duration::ZERO, &overview, &mut nav, false))?;
        let ingress_only = terminal.backend().to_string();
        assert!(
            ingress_only.contains("Outgoing traffic is not visible: it needs Linux 6.6 or later")
        );
        assert!(ingress_only.contains("8.00 Mbps") && !ingress_only.contains("0.50 Mbps"));
        assert!(!ingress_only.contains("OUT"));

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
            16_163,
            started + Duration::from_secs(1),
            sampled_at,
        );
        let overview = Overview {
            started,
            interface: None,
            egress_error: None,
            stats: None,
            history: Directional::default(),
            flows,
            flow_activity,
            inspector: None,
            packets: None,
        };
        let mut terminal = Terminal::new(TestBackend::new(80, 16))?;
        let mut nav = Navigation::default();
        nav.toggle_tab();
        for (selected, column, address) in [
            ("[Remote]", "REMOTE", "10.0.0.250"),
            ("[Local]", "LOCAL", "192.0.2.1"),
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
                [column, "IN Mbps", "OUT Mbps", "SHARE", "STATE"]
                    .iter()
                    .all(|field| line.contains(field))
                    && line.contains("FLOWS") == (column != "FLOW")
            }));
            assert!(screen.lines().any(|line| {
                [address, "42.31", "0.00", "52.1%", "ACTIVE"]
                    .iter()
                    .all(|field| line.contains(field))
            }));
            nav.flows.next_group();
        }
        assert!(terminal.backend().to_string().contains("10.0.0.250:40000"));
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
        let [_, current, _, _, total] = &traffic::interface_lines(None, &Direction::BOTH, 64)[..]
        else {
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
            nav.toggle_tab();
            nav.flows.next_group();
            nav.flows.next_group();
            Ok(Self {
                collector: FlowCollector::new(started, flow_activity),
                display: Display {
                    live: Overview {
                        started,
                        interface: None,
                        egress_error: None,
                        stats: Some(Directional::default()),
                        history: Directional::default(),
                        flows: None,
                        flow_activity,
                        inspector: None,
                        packets: None,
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
            "Current    16.00 Mbps   2000 pps",
            "Average    24.00 Mbps   3000 pps",
            "Peak       16.00 Mbps   2000 pps",
            "Total       2.86 MiB    3000 packets",
            "Avg packet  1000 B ",
            "BANDWIDTH",
            "20M ┤",
        ] {
            assert!(screen.contains(value), "{value} missing in\n{screen}");
        }

        feed.sample(4, &[(2000, 3, 5)]);
        let screen = feed.text()?;
        assert!(screen.contains("EVICTED") && screen.contains(" 3000 packets"));
        assert!(screen.contains("Last seen 2s ago") && screen.contains("Current        —"));

        feed.sample(5, &[(1001, 5, 7)]);
        let screen = feed.text()?;
        assert!(screen.contains("ACTIVE") && screen.contains(" 7 packets"));
        assert!(screen.contains("First seen 0s ago"));
        // The new instance does not inherit the old peak or graph.
        assert!(screen.contains("Peak       0.06 Mbps   7 pps"));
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
            assert!(screen.contains("Current     0.00 Mbps      0 pps"));
            assert!(screen.contains("Peak        0.00 Mbps      0 pps"));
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
        feed.nav.flows.next_group();
        feed.display.enter(&mut feed.nav);
        feed.display.enter(&mut feed.nav);
        let screen = feed.text()?;
        assert!(screen.contains("LOCAL 192.0.2.1  [Esc] Back"));
        assert!(screen.contains(":1001") && screen.contains("10.0.0.2:5000"));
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
            (80, "UDP 255.255.255.255:65535↔255.255.255.255:65535 "),
            (86, "UDP 255.255.255.255:65535 ↔ 255.255.255.255:65535 "),
        ] {
            let screen = feed.screen(width, 24)?.backend().to_string();
            assert!(
                screen.lines().any(|line| {
                    [flow, "9999.99 ", " 0.00 ", "100.0%", " ACTIVE"]
                        .iter()
                        .all(|value| line.contains(value))
                }),
                "{screen}"
            );
        }
        Ok(())
    }

    fn packet(milliseconds: u64, flags: u8, payload: u32) -> Packet {
        let mut packet =
            crate::monitor::sample_packet(Duration::from_millis(milliseconds), payload);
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
        assert!(feed.nav.flow_list_open(&feed.display));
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
}
