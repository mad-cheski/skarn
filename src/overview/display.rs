//! What is on the screen: the live or paused data, and where the user is in it.

use std::{path::Path, rc::Rc, time::Duration};

use super::{
    Overview,
    capture::PacketLog,
    charts::TrafficHistory,
    flows::{FlowList, FlowSample},
    input::View,
    inspector::Inspector,
};
use crate::{
    metrics::Snapshot,
    monitor::{Directional, FlowKey, Packet},
    pcap,
    sockets::Sockets,
};

/// The live data and, while paused, the frozen copy on the screen.
pub(super) struct Display {
    pub(super) live: Overview,
    pub(super) paused: Option<(Overview, Duration)>,
}

impl Display {
    pub(super) fn shown(&self) -> &Overview {
        self.paused
            .as_ref()
            .map_or(&self.live, |(overview, _)| overview)
    }

    pub(super) fn update(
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

    pub(super) fn toggle_pause(&mut self, elapsed: Duration) {
        self.paused = match self.paused {
            Some(_) => None,
            None => Some((self.live.clone(), elapsed)),
        };
    }

    pub(super) fn reset(&mut self, flows: Option<Rc<FlowSample>>, now: Duration) {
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

    pub(super) fn enter(&mut self, nav: &mut Navigation) {
        let Some(sample) = self.shown().flows.clone() else {
            return;
        };
        let Some(key) = nav.list_mut().enter(&sample) else {
            return;
        };
        let inspector = Inspector::open(&sample, key);
        if let Some((overview, _)) = &mut self.paused {
            overview.inspector.clone_from(&inspector);
        }
        self.live.inspector = inspector;
        // The other list tab can still have the packets of another flow.
        let paused = self.paused.as_mut().map(|(overview, _)| overview);
        for overview in std::iter::once(&mut self.live).chain(paused) {
            overview.packets = None;
        }
        nav.detail_tab = nav.tab;
        if self.paused.is_some()
            && let Some(inspector) = &mut self.live.inspector
        {
            inspector.refresh(self.live.flows.as_deref());
        }
        nav.inspector_scroll = 0;
    }

    pub(super) fn read_connection(&mut self, sockets: &mut Sockets) {
        let Some(inspector) = &mut self.live.inspector else {
            return;
        };
        if !inspector.is_tcp() {
            return;
        }
        let info = sockets.tcp_info(inspector.flow());
        inspector.set_connection(&info);
        // The screen can be paused before the flow is opened.
        if let Some((overview, _)) = &mut self.paused
            && let Some(inspector) = &mut overview.inspector
            && inspector.needs_connection()
        {
            inspector.set_connection(&info);
        }
    }

    /// Opens the packets of the inspected flow. A capture is always live, so this ends a pause.
    pub(super) fn open_packets(&mut self, nav: &mut Navigation, now: Duration) {
        self.paused = None;
        self.live.packets = self
            .live
            .inspector
            .as_ref()
            .map(|inspector| PacketLog::new(inspector.flow(), now));
        nav.packet_scroll = 0;
    }

    pub(super) fn captured_flow(&self) -> Option<FlowKey> {
        self.live.packets.as_ref().map(PacketLog::flow)
    }

    /// Returns whether the screen needs to be drawn again.
    pub(super) fn record_packets(
        &mut self,
        nav: &mut Navigation,
        packets: &[Packet],
        missed: u64,
    ) -> bool {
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
    pub(super) fn save_packets(&mut self, directory: &Path, clock_offset: Duration) {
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
    pub(super) fn back(&mut self, nav: &mut Navigation) -> bool {
        let view = nav.view(self.shown());
        match view {
            View::Help => {
                nav.help = false;
                return true;
            }
            View::Overview => return false,
            View::Filter => return nav.list_mut().clear_filter(),
            View::FlowList => {
                let list = nav.list_mut();
                return list.close_row() || list.clear_filter();
            }
            View::Inspector | View::Packets => {}
        }
        let paused = self.paused.as_mut().map(|(overview, _)| overview);
        for overview in std::iter::once(&mut self.live).chain(paused) {
            if view == View::Packets {
                overview.packets = None;
            } else {
                overview.inspector = None;
            }
        }
        true
    }

    pub(super) fn arrow(&self, nav: &mut Navigation, down: bool) {
        let overview = self.shown();
        let scroll = match nav.view(overview) {
            View::Help => &mut nav.help_scroll,
            View::Overview => &mut nav.overview_scroll,
            View::Inspector => &mut nav.inspector_scroll,
            View::Packets => {
                nav.packet_scroll = if down {
                    nav.packet_scroll.saturating_add(1)
                } else {
                    nav.packet_scroll.saturating_sub(1)
                };
                return;
            }
            View::FlowList | View::Filter => {
                match &overview.flows {
                    Some(sample) if down => nav.list_mut().select_next(sample),
                    Some(sample) => nav.list_mut().select_previous(sample),
                    None => {}
                }
                return;
            }
        };
        *scroll = if down {
            scroll.saturating_add(1)
        } else {
            scroll.saturating_sub(1)
        };
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Tab {
    #[default]
    Overview,
    Flows,
    Services,
}

impl Tab {
    pub(super) const ALL: [Self; 3] = [Self::Overview, Self::Flows, Self::Services];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Flows => "Flows",
            Self::Services => "Services",
        }
    }
}

pub(super) struct Navigation {
    pub(super) tab: Tab,
    flows: FlowList,
    services: FlowList,
    /// The tab where the flow in the inspector was opened. The other one shows its list.
    detail_tab: Tab,
    pub(super) overview_scroll: u16,
    pub(super) inspector_scroll: u16,
    pub(super) packet_scroll: usize,
    pub(super) help: bool,
    pub(super) help_scroll: u16,
}

impl Default for Navigation {
    fn default() -> Self {
        Self {
            tab: Tab::default(),
            flows: FlowList::default(),
            services: FlowList::services(),
            detail_tab: Tab::default(),
            overview_scroll: 0,
            inspector_scroll: 0,
            packet_scroll: 0,
            help: false,
            help_scroll: 0,
        }
    }
}

impl Navigation {
    pub(super) fn next_tab(&mut self) {
        self.move_tab(1);
    }

    pub(super) fn previous_tab(&mut self) {
        self.move_tab(Tab::ALL.len() - 1);
    }

    fn move_tab(&mut self, steps: usize) {
        self.tab = Tab::ALL[(self.tab as usize + steps) % Tab::ALL.len()];
    }

    /// The list of the current tab.
    pub(super) fn list(&self) -> &FlowList {
        match self.tab {
            Tab::Services => &self.services,
            Tab::Overview | Tab::Flows => &self.flows,
        }
    }

    pub(super) fn list_mut(&mut self) -> &mut FlowList {
        match self.tab {
            Tab::Services => &mut self.services,
            Tab::Overview | Tab::Flows => &mut self.flows,
        }
    }

    pub(super) fn view(&self, overview: &Overview) -> View {
        let in_detail_tab = self.tab == self.detail_tab;
        if self.help {
            View::Help
        } else if self.tab == Tab::Overview {
            View::Overview
        } else if in_detail_tab && overview.packets.is_some() {
            View::Packets
        } else if in_detail_tab && overview.inspector.is_some() {
            View::Inspector
        } else if self.list().editing_filter() {
            View::Filter
        } else {
            View::FlowList
        }
    }
}
