mod capture;
mod charts;
mod display;
mod flows;
mod input;
mod inspector;
mod theme;
mod traffic;
mod units;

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
use crossterm::event::{self, Event};
use ratatui::{
    DefaultTerminal, Frame,
    layout::{Constraint, Layout},
    style::{Style, Stylize},
    text::{Line, Span},
    widgets::Paragraph,
};
use tokio::runtime::Builder;

use self::capture::PacketLog;
use self::charts::TrafficHistory;
use self::display::{Display, Navigation, Tab};
use self::flows::{ActivityLimits, FlowCollector, FlowSample};
use self::input::{Action, View};
use self::inspector::Inspector;
use crate::{
    metrics::{Collector, Snapshot},
    monitor::{Capture, Direction, Directional, FlowCounters, InterfaceStats, Monitor},
    network::{self, NetworkInterface},
    sockets::{SocketOwners, Sockets},
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const CAPTURE_INTERVAL: Duration = Duration::from_millis(250);
const UNAVAILABLE: &str = "—";
/// Retransmissions above this percentage usually slow a connection down.
const HIGH_LOSS: f64 = 1.0;

/// Without a name, watches the interface of the default route.
pub(crate) fn run(name: Option<String>, flow_active_secs: u64, flow_idle_secs: u64) -> Result<()> {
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
    let name = match name {
        Some(name) => name,
        None => runtime.block_on(network::default_interface(&handle))?,
    };
    let name = name.as_str();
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
    monitor
        .attach(index)
        .with_context(|| format!("Failed to attach the eBPF programs to {name}"))?;
    let interface = read_interface()?;
    ensure!(
        interface.index == index,
        "Interface {name} changed during attachment"
    );
    let sockets = Sockets::watch(index)?;
    let overview = Overview {
        started,
        interface: Some(interface),
        stats: Some(Directional::default()),
        history: Directional::default(),
        flows: Some(Rc::default()),
        flow_activity,
        inspector: None,
        packets: None,
        owners_error: None,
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
        FlowSources { capture, sockets },
    );
    drop(terminal);
    let restored = ratatui::try_restore().context("Failed to restore the terminal");
    result.and(restored)
}

#[derive(Clone)]
struct Overview {
    started: Instant,
    interface: Option<NetworkInterface>,
    stats: Option<Directional<Snapshot>>,
    history: Directional<TrafficHistory>,
    flows: Option<Rc<FlowSample>>,
    flow_activity: ActivityLimits,
    inspector: Option<Inspector>,
    packets: Option<PacketLog>,
    /// Why the processes are unknown.
    owners_error: Option<String>,
}

/// Where the details of the open flow come from.
struct FlowSources {
    capture: Capture,
    sockets: Sockets,
}

fn run_loop(
    terminal: &mut DefaultTerminal,
    name: &str,
    shutdown: &AtomicBool,
    overview: Overview,
    mut read_interface: impl FnMut() -> Option<NetworkInterface>,
    mut read_stats: impl FnMut() -> Result<(Directional<InterfaceStats>, Option<FlowCounters>)>,
    sources: FlowSources,
) -> Result<()> {
    let FlowSources {
        mut capture,
        mut sockets,
    } = sources;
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
            next_refresh = refresh_after(next_refresh, Instant::now());
            display.live.interface = read_interface();
            match sockets.owners() {
                Some(Ok(owners)) => {
                    flow_collector.set_owners(owners);
                    display.live.owners_error = None;
                }
                Some(Err(error)) => {
                    // Old owners could be wrong for a new flow.
                    flow_collector.set_owners(SocketOwners::default());
                    display.live.owners_error = Some(format!("{error:#}"));
                }
                None => {}
            }
            let (stats, flows) = match &display.live.interface {
                Some(interface) if Some(interface.index) == index => {
                    let (stats, flows) = read_stats()?;
                    let flows = flow_collector.sample(
                        flows,
                        total_bytes(&stats),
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
            display.read_connection(&mut sockets);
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

        let action = match event::read()? {
            Event::Resize(..) => {
                redraw = true;
                continue;
            }
            Event::Key(key) => input::action(key, nav.view(display.shown())),
            _ => None,
        };
        let Some(action) = action else { continue };
        redraw = true;
        match action {
            Action::Quit => return Ok(()),
            Action::Back => {
                if !display.back(&mut nav) {
                    return Ok(());
                }
            }
            Action::Pause => display.toggle_pause(started.elapsed()),
            Action::Reset => {
                let (baseline, flows) = read_stats()?;
                let now = Instant::now();
                for direction in Direction::BOTH {
                    collectors[direction].reset(baseline[direction], now);
                }
                let monotonic_now = flows::monotonic_now()?;
                let flows = flow_collector.reset(flows, total_bytes(&baseline), now, monotonic_now);
                display.reset(flows, monotonic_now);
                capture.select(display.captured_flow())?;
                next_refresh = now + REFRESH_INTERVAL;
            }
            Action::Help => {
                nav.help = !nav.help;
                nav.help_scroll = 0;
            }
            Action::NextTab => nav.next_tab(),
            Action::PreviousTab => nav.previous_tab(),
            Action::Up => display.arrow(&mut nav, false),
            Action::Down => display.arrow(&mut nav, true),
            Action::Group => nav.list_mut().next_group(),
            Action::Sort => nav.list_mut().next_sort(),
            Action::ToggleInactive => nav.list_mut().toggle_inactive(),
            Action::Open => {
                display.enter(&mut nav);
                display.read_connection(&mut sockets);
            }
            Action::EditFilter => nav.list_mut().edit_filter(),
            Action::Type(character) => nav.list_mut().type_filter(character),
            Action::Erase => nav.list_mut().erase_filter(),
            Action::ApplyFilter => nav.list_mut().apply_filter(),
            Action::Capture => display.open_packets(&mut nav, flows::monotonic_now()?),
            Action::Save => {
                let wall_clock = SystemTime::now().duration_since(UNIX_EPOCH)?;
                let clock_offset = wall_clock.saturating_sub(flows::monotonic_now()?);
                display.save_packets(Path::new("."), clock_offset);
            }
        }
    }

    Ok(())
}

/// Keeps a fixed pace, so every second of the graphs has a sample. After a delay it starts
/// over, because a rate measured over a very short time is not reliable.
fn refresh_after(previous: Instant, now: Instant) -> Instant {
    let next = previous + REFRESH_INTERVAL;
    if next < now + REFRESH_INTERVAL / 2 {
        now + REFRESH_INTERVAL
    } else {
        next
    }
}

fn total_bytes(stats: &Directional<InterfaceStats>) -> u64 {
    stats.ingress.total.bytes + stats.egress.total.bytes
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
    let view = nav.view(overview);
    let path = view_path(view, nav);
    let mut header = header_lines(name, &path, elapsed, width, nav.tab, paused);
    let mut footer = shortcut_lines(paused, width);
    let mut fields = text_lines(view, overview, elapsed, width, 0);
    // In a narrow terminal, Flows can use two lines for controls and three for a flow.
    let body_rows = fields.as_ref().map_or(6, |fields| {
        fields.iter().filter(|line| !line.spans.is_empty()).count()
    });
    let height = usize::from(area.height);
    // The graphs take the lines that nothing else uses, except two around the tabs.
    let used = fields.as_ref().map_or(height, Vec::len) + header.len() + footer.len() + 2;
    if used < height {
        fields = text_lines(view, overview, elapsed, width, height - used);
    }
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
            Some(packets) if view == View::Packets => {
                packets.render(frame, body, &mut nav.packet_scroll);
            }
            _ => flows::render(
                frame,
                body,
                overview.flows.as_deref(),
                nav.list_mut(),
                overview.owners_error.as_deref(),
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

/// The content of a view that is only text. `spare` is the number of lines that its graphs
/// can use beyond their smallest size.
fn text_lines(
    view: View,
    overview: &Overview,
    elapsed: Duration,
    width: usize,
    spare: usize,
) -> Option<Vec<Line<'static>>> {
    match view {
        View::Help => Some(help_lines()),
        View::Overview => {
            let mut lines = interface_lines(overview.interface.as_ref(), width);
            lines.extend(traffic::interface_lines(overview.stats, width));
            lines.push(Line::default());
            lines.extend(charts::lines(&overview.history, elapsed, width, spare));
            lines.push(Line::default());
            lines.extend(traffic::protocol_lines(overview.stats, width));
            Some(lines)
        }
        View::Inspector => overview
            .inspector
            .as_ref()
            .map(|inspector| inspector.lines(elapsed, width, spare)),
        View::FlowList | View::Filter | View::Packets => None,
    }
}

/// Where the user is, for the title.
fn view_path(view: View, nav: &Navigation) -> String {
    let tab = nav.tab.label().to_uppercase();
    match (view, nav.list().opened()) {
        (View::Help, _) => "HELP".to_owned(),
        (View::Overview, _) | (View::FlowList | View::Filter, None) => tab,
        (View::FlowList | View::Filter, Some(label)) => format!("{tab} / {label}"),
        (View::Inspector, _) => format!("{tab} / DETAILS"),
        (View::Packets, _) => format!("{tab} / PACKETS"),
    }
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
    let mut lines = vec![Line::from("─".repeat(width)).dim()];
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
        key("[S] Change the order of the flows"),
        key("[/] Filter the flows, by words such as tcp :443"),
        key("[A] Show or hide inactive flows"),
        key("[Enter] Select, then open a row"),
        key("[C] Capture packet headers of the open flow"),
        key("[S] Save captured headers in the current directory"),
        key("[Esc] Go back, or quit from a tab"),
        key("[?] or [Esc] Close help"),
        key("[↑] [↓] Select a flow or scroll"),
        Line::default(),
        Line::from("● active  ◐ idle  ○ inactive  ▼ order of the list").dim(),
        Line::from("SHARE is the percentage of all bytes in the latest").dim(),
        Line::from("sample. For a protocol, it is of all packets.").dim(),
        Line::from("OTHER is ARP and any protocol without a row.").dim(),
        Line::from("FLOWS counts the flows of a row in the list.").dim(),
        Line::from("PROCESS is — for traffic of other machines and containers.").dim(),
        Line::from("A service is a program that waits for clients. RTT is the").dim(),
        Line::from("median of its open connections, and RETRANS is how much").dim(),
        Line::from("of what it sent to them was sent again.").dim(),
        Line::from("REMOTE and LOCAL are the ends of a flow, seen from here.").dim(),
        Line::from("A captured packet can be larger than the MTU.").dim(),
        Line::from("A flow's peak and graphs start when it is opened.").dim(),
    ]
}

fn header_lines(
    name: &str,
    path: &str,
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
    let title = theme::section(format!("SKARN / {path}"));
    // The clock stops while the display is paused.
    let status = if paused {
        Line::from(vec![
            " PAUSED ".fg(theme::WARNING).bold().reversed(),
            "  ".into(),
            time.fg(theme::WARNING).bold(),
        ])
    } else {
        Line::from(time)
    };
    let used = title.width() + status.width();
    let mut lines = if width > used {
        let mut line = Line::from(vec![title, " ".repeat(width - used).into()]);
        line.extend(status);
        vec![line]
    } else {
        vec![Line::from(title), status]
    };

    lines.push(Line::from("─".repeat(width)).dim());
    let mut tabs = Line::default();
    for (index, item) in Tab::ALL.into_iter().enumerate() {
        if index > 0 {
            tabs.push_span("      ");
        }
        tabs.push_span(tab_label(item.label(), item == tab));
    }
    tabs.extend(["   ".into(), "[Tab]".fg(theme::ACCENT)]);
    lines.push(tabs);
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
    let heading = Line::from(vec![
        theme::section("INTERFACE"),
        "  ".into(),
        state.clone(),
        "  MTU ".dim(),
        mtu.clone(),
    ]);
    let mut lines = if heading.width() <= width {
        vec![heading]
    } else {
        let field = |label: &str, value| Line::from(vec![format!("{label:<11}").dim(), value]);
        vec![
            Line::from(theme::section("INTERFACE")),
            field("State", state),
            field("MTU", mtu),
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
mod tests;
