//! Follows a player whose public address changes in game. Geyser sends the game to the address
//! it chose at the join until that address has been silent for 30 seconds, and then ends the
//! game, even if the player has long been sending from another one. So the proxy keeps the
//! backend socket and moves it to the new address, and Geyser sees no change.
//!
//! A check from a new address proves little, because it can be copied and its source forged.
//! What counts is the answer to a check of the backend that went to that address alone: its
//! random transaction ID is known only there, and only the player can sign the answer. The
//! backend checks every new address once. Later its checks of a silent address are lent to
//! another one of the player.
//!
//! Geyser repeats a check until it is answered, so a lost one does no harm. But it never again
//! checks an address whose answer it has accepted, even if the session there has ended since.
//! Such an address borrows checks as well, and proves itself in the same way.
//!
//! This does not rule out a go-between that can pass the check on to the player and gets the
//! signed answer back. The answer also names the address that the player got the check from,
//! but that cannot tell them apart: NAT may change it on either side, and its value is known
//! to anyone who can forge the proxy's address.
use crate::stun::{self, Transaction};
use parking_lot::Mutex;
use std::{
    cmp::Reverse,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::time::Instant;

// A player in game sends many datagrams per second.
const SILENCE: Duration = Duration::from_secs(1);
// How long an answer proves an address.
const FRESH: Duration = Duration::from_secs(5);

/// A client address and the local address it sends to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Path {
    pub(crate) peer: SocketAddrV4,
    pub(crate) dst: Ipv4Addr,
}
/// The index of a UDP route, and a number that no other session on it has.
pub(crate) type Id = (usize, u64);

/// One open session of the join.
struct Leg {
    id: Id,
    path: Path,
    // When the client last used it. The source may be forged.
    heard: Instant,
    // The latest check that the backend sent through this session. None if the backend has not
    // checked this address since the session opened.
    latest: Option<Transaction>,
    // A check that only this path has seen, until it is answered.
    check: Option<Transaction>,
    // The player has answered one from here, and until when that proves the path.
    known: bool,
    proven: Option<Instant>,
    // How many checks it has borrowed since the player last answered one from here.
    missed: u32,
}
/// The sessions of the join on one UDP route. Each route has its own backend, and its own game.
#[derive(Default)]
struct State {
    route: usize,
    // One for each session, which max_udp_sessions_per_ip limits.
    legs: Vec<Leg>,
    // The session through which the backend sends the game.
    serving: Option<Id>,
    // That one left a check without an answer. Forged datagrams cannot hide this.
    lost: bool,
    // Another path got the latest check that came through it.
    lent: bool,
}
impl State {
    fn leg(&mut self, id: Id) -> Option<&mut Leg> {
        self.legs.iter_mut().find(|l| l.id == id)
    }
    /// Returns when the client last used the serving session, if that no longer works.
    fn silent(&mut self, now: Instant) -> Option<Instant> {
        let (id, lost) = (self.serving?, self.lost);
        let heard = self.leg(id)?.heard;
        (lost || now >= heard + SILENCE).then_some(heard)
    }
    /// Picks the path that gets a check in place of the serving one. Forged datagrams can make
    /// a dead path look used, but not answer for it, so each missed check puts it further back.
    /// A path that the backend is checking itself has to answer that check first.
    fn borrower(&mut self, now: Instant, allowed: impl Fn(Ipv4Addr) -> bool) -> Option<&mut Leg> {
        let (serving, silent) = (self.serving?, self.silent(now)?);
        let lost = self.lost;
        let others = self.legs.iter_mut().filter(|l| {
            l.id != serving
                && (l.known || l.latest.is_none())
                && (lost || l.heard > silent)
                && allowed(*l.path.peer.ip())
        });
        others.max_by_key(|l| (Reverse(l.missed), l.known, l.heard))
    }
}
/// What is known about the sessions of one join.
pub(crate) struct Roam {
    // Signs the client's answers. Without it the join never moves.
    password: Option<Box<[u8]>>,
    // One for each UDP route with a session.
    states: Mutex<Vec<State>>,
}
fn on(states: &mut [State], id: Id) -> Option<&mut State> {
    states.iter_mut().find(|s| s.route == id.0)
}
impl Roam {
    pub(crate) fn new(password: Option<&[u8]>) -> Self {
        Self {
            password: password.map(Into::into),
            states: Mutex::default(),
        }
    }
    /// Whether the session takes part.
    pub(crate) fn has(&self, id: Id) -> bool {
        on(&mut self.states.lock(), id).is_some_and(|s| s.leg(id).is_some())
    }
    /// Whether the datagram is the player's answer to the check that only this path has seen.
    fn answered(&self, id: Id, data: &[u8]) -> Option<Transaction> {
        let password = self.password.as_ref()?;
        let answer = stun::confirmed(data)?;
        let asked = on(&mut self.states.lock(), id)?.leg(id)?.check == Some(answer);
        // The lock is free again, so that bad signatures do not hold up the backend's side.
        (asked && stun::signed(data, password)).then_some(answer)
    }
    /// Notes a datagram from the client. Returns the session that has to trade paths with this
    /// one, if the player has moved here.
    pub(crate) fn sent(&self, id: Id, path: Path, data: &[u8]) -> Option<Id> {
        self.password.as_ref()?;
        let answer = self.answered(id, data);
        let mut states = self.states.lock();
        if on(&mut states, id).is_none() {
            let route = id.0;
            states.push(State {
                route,
                ..State::default()
            });
        }
        let state = on(&mut states, id)?;
        let now = Instant::now();
        let Some(leg) = state.leg(id) else {
            state.legs.push(Leg {
                id,
                path,
                heard: now,
                latest: None,
                check: None,
                known: false,
                proven: None,
                missed: 0,
            });
            return None;
        };
        leg.heard = now;
        // Another path may have seen the check in the meantime.
        if answer.is_some() && answer == leg.check {
            (leg.check, leg.known, leg.proven) = (None, true, Some(now + FRESH));
            leg.missed = 0;
        }
        let proven = leg.proven;
        let serving = state.serving?;
        if id == serving {
            state.lost &= state.leg(id)?.check.is_some();
            return None;
        }
        if proven.is_none_or(|until| now > until) {
            return None;
        }
        state.silent(now)?;
        let old = state.leg(serving)?;
        let (from, heard, known) = (old.path, old.heard, old.known);
        (old.path, old.heard, old.check) = (path, now, None);
        (old.known, old.proven, old.missed) = (true, proven, 0);
        // The way back takes a new answer.
        let new = state.leg(id)?;
        (new.path, new.heard, new.check) = (from, heard, None);
        // It has just failed, so any other known path goes first.
        (new.known, new.proven, new.missed) = (known, None, 1);
        (state.lost, state.lent) = (false, false);
        Some(serving)
    }
    /// Notes a datagram from the backend. Returns where a check has to go, which may not be
    /// where the client of this session is, or is anymore.
    pub(crate) fn received(
        &self,
        id: Id,
        data: &[u8],
        allowed: impl Fn(Ipv4Addr) -> bool,
    ) -> Option<Path> {
        self.password.as_ref()?;
        let mut states = self.states.lock();
        let state = on(&mut states, id)?;
        let game = !data.is_empty() && !stun::is_stun(data);
        // A session that is closing has no leg anymore.
        if game && state.serving != Some(id) && state.leg(id).is_some() {
            (state.serving, state.lost) = (Some(id), false);
            state.lent = false;
        }
        let check = stun::requested(data)?;
        let serving = state.serving == Some(id);
        let leg = state.leg(id)?;
        // Another path may have seen a repeated check.
        let repeated = leg.latest.replace(check) == Some(check);
        if !serving {
            leg.check = if repeated { leg.check } else { Some(check) };
            return Some(leg.path);
        }
        if !repeated {
            let waiting = leg.check.is_some();
            state.lost |= waiting;
            // A live client needs some of the checks to keep the connection, so never lend two
            // in a row.
            let lent = std::mem::replace(&mut state.lent, true);
            if let (false, Some(leg)) = (lent, state.borrower(Instant::now(), allowed)) {
                leg.check = Some(check);
                leg.missed = leg.missed.saturating_add(1);
                return Some(leg.path);
            }
            state.leg(id)?.check = Some(check);
        }
        state.lent = false;
        // The serving path sees this one, so another path can no longer prove anything with it.
        let others = state.legs.iter_mut().filter(|l| l.id != id);
        for leg in others.filter(|l| l.check == Some(check)) {
            leg.check = None;
        }
        state.leg(id).map(|l| l.path)
    }
    /// Forgets a session that has ended, or is about to.
    pub(crate) fn closed(&self, id: Id) {
        self.states.lock().retain_mut(|s| {
            s.legs.retain(|l| l.id != id);
            !s.legs.is_empty()
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ring::hmac;
    pub(crate) const PASSWORD: &[u8] = b"0123456789abcdefghijkl";
    const OLD: Id = (0, 1);
    const NEW: Id = (0, 2);
    const GAME: &[u8] = &[23];

    fn path(host: u8) -> Path {
        Path {
            peer: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, host), 5),
            dst: Ipv4Addr::LOCALHOST,
        }
    }
    pub(crate) fn message(kind: u8, size: u8, id: u8) -> Vec<u8> {
        [&[kind, 1, 0, size, 0x21, 0x12, 0xa4, 0x42][..], &[id; 12]].concat()
    }
    pub(crate) fn signed(id: u8, password: &[u8]) -> Vec<u8> {
        let mut data = message(1, 24, id);
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password);
        let mac = hmac::sign(&key, &data);
        data.extend([0, 8, 0, 20]);
        data.extend(mac.as_ref());
        data
    }
    async fn pass(millis: u64) {
        tokio::time::advance(Duration::from_millis(millis)).await;
    }
    impl Roam {
        /// A game on the first path, and a second one that the client has used once.
        fn game() -> Self {
            let roam = Self::new(Some(PASSWORD));
            assert_eq!(roam.sent(OLD, path(1), GAME), None);
            assert_eq!(roam.received(OLD, GAME, |_| true), None);
            assert_eq!(roam.sent(NEW, path(2), GAME), None);
            roam
        }
        /// Returns the path that borrows the check, if one does.
        fn check(&self, id: Id, check: u8) -> Option<Path> {
            self.check_if(id, check, |_| true)
        }
        fn check_if(&self, id: Id, check: u8, f: impl Fn(Ipv4Addr) -> bool) -> Option<Path> {
            let to = self.received(id, &message(0, 0, check), f);
            let own = on(&mut self.states.lock(), id).and_then(|s| Some(s.leg(id)?.path));
            to.filter(|_| to != own)
        }
        fn serving(&self) -> Option<Id> {
            on(&mut self.states.lock(), OLD)?.serving
        }
        fn answer(&self, id: Id, host: u8, check: u8) -> Option<Id> {
            self.sent(id, path(host), &signed(check, PASSWORD))
        }
        fn uses(&self, id: Id, host: u8) -> Option<Id> {
            self.sent(id, path(host), GAME)
        }
    }
    #[tokio::test(start_paused = true)]
    async fn the_first_check_of_a_new_address_moves_the_game() {
        let roam = Roam::game();
        assert_eq!(roam.check(NEW, 1), None);
        pass(1000).await;
        // Neither another password, another check, another session nor no signature will do.
        for (id, data) in [
            (NEW, signed(1, b"another password 012345")),
            (NEW, signed(2, PASSWORD)),
            (OLD, signed(1, PASSWORD)),
            (NEW, message(1, 0, 1)),
            (NEW, message(0, 0, 1)),
        ] {
            pass(1000).await;
            assert_eq!(roam.sent(id, path(2), &data), None);
        }
        pass(1000).await;
        assert_eq!(roam.answer(NEW, 2, 1), Some(OLD));
        // The old address proves nothing with the same check, nor by being used.
        pass(1000).await;
        assert_eq!(roam.answer(NEW, 1, 1), None);
        assert_eq!(roam.check(NEW, 1), None);
        assert_eq!(roam.answer(NEW, 1, 1), None);
    }
    #[tokio::test(start_paused = true)]
    async fn the_game_stays_while_its_address_works() {
        let roam = Roam::game();
        assert_eq!(roam.check(NEW, 1), None);
        pass(999).await;
        assert_eq!(roam.answer(NEW, 2, 1), None);
        // The proof still counts when the old address falls silent, but not for long.
        roam.uses(OLD, 1);
        pass(999).await;
        assert_eq!(roam.uses(NEW, 2), None);
        pass(4002).await;
        assert_eq!(roam.uses(NEW, 2), None);
        let roam = Roam::game();
        roam.check(NEW, 1);
        assert_eq!(roam.answer(NEW, 2, 1), None);
        pass(1000).await;
        assert_eq!(roam.uses(NEW, 2), Some(OLD));
    }
    #[tokio::test(start_paused = true)]
    async fn a_known_address_borrows_every_second_check() {
        let roam = Roam::game();
        roam.check(NEW, 1);
        roam.answer(NEW, 2, 1);
        assert_eq!(roam.check(OLD, 2), None);
        assert_eq!(roam.answer(OLD, 1, 2), None);
        pass(6000).await;
        roam.uses(NEW, 2);
        assert_eq!(roam.check(OLD, 3), Some(path(2)));
        // The old address sees this one, so an answer from the new one is worth nothing.
        assert_eq!(roam.check(OLD, 3), None);
        assert_eq!(roam.answer(NEW, 2, 3), None);
        assert_eq!(roam.check(OLD, 4), Some(path(2)));
        assert_eq!(roam.check(OLD, 5), None);
        // A late answer is as good.
        assert_eq!(roam.answer(NEW, 2, 4), Some(OLD));
        // The way back.
        pass(1000).await;
        roam.uses(NEW, 1);
        assert_eq!(roam.check(OLD, 6), Some(path(1)));
        assert_eq!(roam.answer(NEW, 1, 6), Some(OLD));
    }
    #[tokio::test(start_paused = true)]
    async fn forged_datagrams_neither_hide_a_dead_address_nor_take_part() {
        let roam = Roam::game();
        let junk = |host| assert_eq!(roam.uses((0, u64::from(host)), host), None);
        roam.check(NEW, 1);
        roam.answer(NEW, 2, 1);
        assert_eq!(roam.check(OLD, 2), None);
        pass(6000).await;
        junk(3);
        junk(3);
        assert_eq!(roam.uses(OLD, 1), None);
        // The address left a check without an answer, however often it seems to be used.
        assert_eq!(roam.check(OLD, 3), Some(path(2)));
        roam.uses(OLD, 1);
        junk(3);
        assert_eq!(roam.answer(NEW, 2, 3), Some(OLD));
        // An answer shows that it works.
        let roam = Roam::game();
        roam.check(NEW, 1);
        roam.answer(NEW, 2, 1);
        roam.check(OLD, 2);
        roam.answer(OLD, 1, 2);
        assert_eq!(roam.check(OLD, 3), None);
    }
    #[tokio::test(start_paused = true)]
    async fn other_sessions_never_take_part() {
        // Blocked addresses.
        let roam = Roam::game();
        roam.check(NEW, 1);
        roam.answer(NEW, 2, 1);
        pass(6000).await;
        roam.uses(NEW, 2);
        let blocked = |ip: Ipv4Addr| ip.octets()[3] != 2;
        assert_eq!(roam.check_if(OLD, 2, blocked), None);
        // Closed ones, and those of another UDP route.
        roam.closed(NEW);
        assert_eq!(roam.check(OLD, 3), None);
        roam.uses((1, 2), 2);
        roam.check((1, 2), 4);
        assert_eq!(roam.answer((1, 2), 2, 4), None);
        pass(6000).await;
        roam.uses((1, 2), 2);
        assert_eq!(roam.check(OLD, 5), None);
        // The backend may choose the second path itself.
        let roam = Roam::game();
        roam.check(NEW, 1);
        roam.received(NEW, GAME, |_| true);
        pass(6000).await;
        assert_eq!(roam.answer(NEW, 2, 1), None);
        // Without a password nothing can be proven.
        let roam = Roam {
            password: None,
            ..Roam::game()
        };
        roam.check(NEW, 1);
        pass(6000).await;
        assert_eq!(roam.answer(NEW, 2, 1), None);
    }
    #[tokio::test(start_paused = true)]
    async fn a_dead_address_does_not_keep_the_checks_from_a_live_one() {
        let other: Id = (0, 3);
        let roam = Roam::game();
        roam.uses(other, 3);
        for (id, host) in [(OLD, 1), (NEW, 2), (other, 3)] {
            roam.check(id, host);
            roam.answer(id, host, host);
        }
        pass(6000).await;
        roam.uses(other, 3);
        pass(1).await;
        roam.uses(NEW, 2);
        assert_eq!(roam.check(OLD, 4), Some(path(2)));
        assert_eq!(roam.answer(NEW, 2, 4), Some(OLD));
        // The path that was left behind keeps the time it was last used.
        let heard = |id| on(&mut roam.states.lock(), id).and_then(|s| Some(s.leg(id)?.heard));
        assert!(heard(NEW) < heard(other));
        // Forged datagrams from there make it look used. The new address dies at once, and the
        // player goes on to the third one.
        roam.uses(NEW, 1);
        assert_eq!(roam.check(OLD, 5), None);
        pass(6000).await;
        roam.uses(other, 3);
        pass(1).await;
        roam.uses(NEW, 1);
        assert_eq!(roam.check(OLD, 6), Some(path(3)));
        // That answer gets lost, so each of them gets a turn.
        for (check, host) in [(7, None), (8, Some(1)), (9, None), (10, Some(3))] {
            roam.uses(NEW, 1);
            assert_eq!(roam.check(OLD, check), host.map(path));
        }
        assert_eq!(roam.answer(other, 3, 10), Some(OLD));
    }
    #[tokio::test(start_paused = true)]
    async fn a_repeated_check_still_proves_the_address() {
        // The first copy, or the answer to it, was lost. Geyser sends the same check again.
        let roam = Roam::game();
        for _ in 0..3 {
            assert_eq!(roam.check(NEW, 1), None);
            pass(1000).await;
        }
        assert_eq!(roam.answer(NEW, 2, 1), Some(OLD));
    }
    #[tokio::test(start_paused = true)]
    async fn an_address_that_the_backend_does_not_check_again_borrows() {
        let roam = Roam::game();
        pass(1000).await;
        roam.uses(NEW, 2);
        assert_eq!(roam.check(OLD, 1), Some(path(2)));
        // It still has to answer.
        assert_eq!(roam.uses(NEW, 2), None);
        assert_eq!(roam.answer(NEW, 2, 1), Some(OLD));
        // One that the backend checks itself has to answer that check first.
        let roam = Roam::game();
        roam.check(NEW, 1);
        pass(1000).await;
        roam.uses(NEW, 2);
        assert_eq!(roam.check(OLD, 2), None);
    }
    #[tokio::test(start_paused = true)]
    async fn each_udp_route_has_its_own_game() {
        let roam = Roam::game();
        let other: [Id; 2] = [(1, 1), (1, 2)];
        roam.uses(other[0], 3);
        roam.received(other[0], GAME, |_| true);
        roam.uses(other[1], 4);
        // The game on the other route came last, and hides neither this one nor its checks.
        for (new, old, host) in [(NEW, OLD, 2), (other[1], other[0], 4)] {
            assert_eq!(roam.check(new, host), None);
            pass(1000).await;
            assert_eq!(roam.answer(new, host, host), Some(old));
        }
        for id in [OLD, NEW, other[0], other[1]] {
            roam.closed(id);
        }
        assert!(roam.states.lock().is_empty());
    }
    #[tokio::test(start_paused = true)]
    async fn the_next_check_after_a_move_can_be_lent_again() {
        let roam = Roam::game();
        for (id, host) in [(OLD, 1), (NEW, 2)] {
            roam.check(id, host);
            roam.answer(id, host, host);
        }
        pass(6000).await;
        roam.uses(NEW, 2);
        assert_eq!(roam.check(OLD, 3), Some(path(2)));
        assert_eq!(roam.answer(NEW, 2, 3), Some(OLD));
        // The player is back at the first address before the backend checks again.
        pass(1000).await;
        roam.uses(NEW, 1);
        assert_eq!(roam.check(OLD, 4), Some(path(1)));
    }
    #[tokio::test(start_paused = true)]
    async fn only_game_data_of_an_open_session_names_the_serving_one() {
        let roam = Roam::game();
        roam.received(NEW, &[], |_| true);
        assert_eq!(roam.serving(), Some(OLD));
        // The first session is about to end, but its backend socket is still open.
        roam.closed(OLD);
        roam.received(NEW, GAME, |_| true);
        roam.received(OLD, GAME, |_| true);
        assert_eq!(roam.serving(), Some(NEW));
        roam.check(NEW, 1);
        pass(1000).await;
        assert_eq!(roam.answer(NEW, 2, 1), None);
    }
}
