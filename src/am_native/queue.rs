use crate::backends::RepeatMode;

/// Pure queue/order model for the native engine.
///
/// `order` holds occurrence indices into `tracks`, so duplicate tracks remain
/// distinct occurrences. Queue mutations never need to know about playback or
/// I/O; the player decides when to commit a target order position.
#[derive(Clone, Debug)]
pub struct Queue<T> {
    tracks: Vec<T>,
    order: Vec<usize>,
    pos: Option<usize>,
    shuffle: bool,
    repeat: RepeatMode,
}

impl<T> Default for Queue<T> {
    fn default() -> Self {
        Self {
            tracks: Vec::new(),
            order: Vec::new(),
            pos: None,
            shuffle: false,
            repeat: RepeatMode::Off,
        }
    }
}

impl<T: Clone> Queue<T> {
    pub fn new(
        tracks: Vec<T>,
        start: usize,
        shuffle: bool,
        seed: u64,
        repeat: RepeatMode,
    ) -> Self {
        let mut q = Self::default();
        q.reset(tracks, start, shuffle, seed, repeat);
        q
    }

    /// Replaces the queue. In shuffle mode the selected occurrence is pinned
    /// at the head and the remaining occurrences are shuffled deterministically.
    /// Returns the selected occurrence index.
    pub fn reset(
        &mut self,
        tracks: Vec<T>,
        start: usize,
        shuffle: bool,
        seed: u64,
        repeat: RepeatMode,
    ) -> Option<usize> {
        self.tracks = tracks;
        self.repeat = repeat;
        let n = self.tracks.len();
        if n == 0 {
            self.order.clear();
            self.pos = None;
            self.shuffle = shuffle;
            return None;
        }
        let selected = start.min(n - 1);
        self.shuffle = shuffle;
        if shuffle {
            self.order = shuffled_occurrences(n, seed, Some(selected));
            self.pos = Some(0);
        } else {
            self.order = (0..n).collect();
            self.pos = Some(selected);
        }
        Some(selected)
    }

    pub fn len(&self) -> usize {
        self.tracks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tracks.is_empty()
    }

    pub fn tracks(&self) -> &[T] {
        &self.tracks
    }

    pub fn order(&self) -> &[usize] {
        &self.order
    }

    pub fn position(&self) -> Option<usize> {
        self.pos
    }

    pub fn shuffle(&self) -> bool {
        self.shuffle
    }

    pub fn repeat(&self) -> RepeatMode {
        self.repeat
    }

    pub fn current_occurrence(&self) -> Option<usize> {
        self.pos.and_then(|p| self.order.get(p).copied())
    }

    pub fn current(&self) -> Option<&T> {
        self.current_occurrence().and_then(|i| self.tracks.get(i))
    }

    pub fn track_at_order(&self, order_pos: usize) -> Option<(usize, &T)> {
        let occ = *self.order.get(order_pos)?;
        self.tracks.get(occ).map(|t| (occ, t))
    }

    /// Target **order position** for an explicit Next/Previous. RepeatOne is
    /// ignored for manual skips; RepeatAll wraps at the ends.
    pub fn manual_target(&self, delta: i8) -> Option<usize> {
        let pos = self.pos?;
        let len = self.order.len();
        if len == 0 {
            return None;
        }
        let next = pos as isize + delta as isize;
        if next >= 0 && (next as usize) < len {
            return Some(next as usize);
        }
        if self.repeat == RepeatMode::All {
            let wrapped = next.rem_euclid(len as isize) as usize;
            return Some(wrapped);
        }
        None
    }

    /// Target **order position** for natural track end. RepeatOne stays on the
    /// current occurrence, RepeatAll wraps, RepeatOff stops at the tail.
    pub fn auto_target(&self) -> Option<usize> {
        let pos = self.pos?;
        let len = self.order.len();
        if len == 0 {
            return None;
        }
        match self.repeat {
            RepeatMode::One => Some(pos),
            RepeatMode::All => Some((pos + 1) % len),
            RepeatMode::Off => (pos + 1 < len).then_some(pos + 1),
        }
    }

    /// Commits an order position already selected by [manual_target] or
    /// [auto_target]. Returns the new occurrence index.
    pub fn commit_target(&mut self, order_pos: usize) -> Option<usize> {
        if order_pos >= self.order.len() {
            return None;
        }
        self.pos = Some(order_pos);
        self.current_occurrence()
    }

    /// Mutates the cursor to the manual target and returns its occurrence.
    pub fn step_manual(&mut self, delta: i8) -> Option<usize> {
        let target = self.manual_target(delta)?;
        self.commit_target(target)
    }

    /// Mutates the cursor to the natural-end target and returns its occurrence.
    pub fn step_auto(&mut self) -> Option<usize> {
        let target = self.auto_target()?;
        self.commit_target(target)
    }

    pub fn jump_to_order_pos(&mut self, order_pos: usize) -> Option<usize> {
        self.commit_target(order_pos)
    }

    pub fn jump_to_occurrence(&mut self, occurrence: usize) -> bool {
        let Some(order_pos) = self.order.iter().position(|&o| o == occurrence) else {
            return false;
        };
        self.pos = Some(order_pos);
        true
    }

    pub fn set_repeat(&mut self, mode: RepeatMode) {
        self.repeat = mode;
    }

    /// Toggles shuffle while keeping the currently playing occurrence current.
    /// When shuffle turns off, natural track order is restored.
    pub fn set_shuffle(&mut self, on: bool, seed: u64) {
        if self.shuffle == on {
            return;
        }
        let current = self.current_occurrence();
        self.shuffle = on;
        if self.tracks.is_empty() {
            self.order.clear();
            self.pos = None;
            return;
        }
        if on {
            self.order = shuffled_occurrences(self.tracks.len(), seed, current);
            self.pos = current.map(|_| 0);
        } else {
            self.order = (0..self.tracks.len()).collect();
            self.pos = current.and_then(|occ| self.order.iter().position(|&o| o == occ));
        }
    }

    /// Inserts new tracks immediately after the current occurrence.
    pub fn insert_next(&mut self, new_tracks: Vec<T>) {
        if new_tracks.is_empty() {
            return;
        }
        let base = self.tracks.len();
        let occs: Vec<usize> = (base..base + new_tracks.len()).collect();
        self.tracks.extend(new_tracks);
        match self.pos {
            Some(p) if p <= self.order.len() => {
                let at = p + 1;
                self.order.splice(at..at, occs);
            }
            _ => self.order.extend(occs),
        }
    }

    /// Appends tracks at the end of the queue.
    pub fn insert_last(&mut self, new_tracks: Vec<T>) {
        if new_tracks.is_empty() {
            return;
        }
        let base = self.tracks.len();
        let occs: Vec<usize> = (base..base + new_tracks.len()).collect();
        self.tracks.extend(new_tracks);
        self.order.extend(occs);
    }

    /// Removes an upcoming occurrence. Never removes the current or a past
    /// occurrence. Returns true when removed.
    pub fn remove_upcoming(&mut self, occurrence: usize) -> bool {
        let Some(order_pos) = self.order.iter().position(|&o| o == occurrence) else {
            return false;
        };
        if let Some(pos) = self.pos {
            if order_pos <= pos || occurrence >= self.tracks.len() {
                return false;
            }
        } else if occurrence >= self.tracks.len() {
            return false;
        }
        self.order.remove(order_pos);
        self.tracks.remove(occurrence);
        for slot in &mut self.order {
            if *slot > occurrence {
                *slot -= 1;
            }
        }
        true
    }

    /// Moves an upcoming occurrence within the upcoming part of the order.
    pub fn move_upcoming(&mut self, occurrence: usize, to_order_pos: usize) -> bool {
        let Some(from) = self.order.iter().position(|&o| o == occurrence) else {
            return false;
        };
        let min_pos = self.pos.map_or(0, |p| p + 1);
        if from < min_pos {
            return false;
        }
        let last = self.order.len().saturating_sub(1);
        let to = to_order_pos.clamp(min_pos, last);
        if to == from {
            return true;
        }
        let occ = self.order.remove(from);
        self.order.insert(to, occ);
        true
    }

    /// Drops everything after the current occurrence.
    pub fn clear_next(&mut self) {
        if let Some(pos) = self.pos {
            self.order.truncate(pos + 1);
        }
    }

    /// Replaces the upcoming part while preserving the history through the
    /// current occurrence. With no current selection, replaces the whole tail.
    pub fn set_upcoming(&mut self, new_tracks: Vec<T>) {
        let base = self.tracks.len();
        let occs: Vec<usize> = (base..base + new_tracks.len()).collect();
        self.tracks.extend(new_tracks);
        if let Some(pos) = self.pos {
            self.order.truncate(pos + 1);
            self.order.extend(occs);
        } else {
            self.order.extend(occs);
        }
    }

    /// Returns the upcoming order positions in playback order.
    pub fn upcoming_positions(&self) -> impl Iterator<Item = usize> + '_ {
        let start = self.pos.map_or(0, |p| p + 1);
        start..self.order.len()
    }
}

fn shuffled_occurrences(n: usize, seed: u64, pin_first: Option<usize>) -> Vec<usize> {
    let mut order: Vec<usize> = (0..n).collect();
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    for i in (1..n).rev() {
        state = splitmix64(state);
        let j = (state % (i as u64 + 1)) as usize;
        order.swap(i, j);
    }
    if let Some(pin) = pin_first {
        if pin < n {
            if let Some(i) = order.iter().position(|&x| x == pin) {
                order.remove(i);
                order.insert(0, pin);
            }
        }
    }
    order
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracks(n: usize) -> Vec<usize> {
        (0..n).collect()
    }

    #[test]
    fn reset_shuffle_pins_selected_track_and_keeps_every_occurrence() {
        let q = Queue::new(tracks(6), 3, true, 42, RepeatMode::Off);
        assert_eq!(q.current_occurrence(), Some(3));
        assert_eq!(q.position(), Some(0));
        let mut seen = q.order().to_vec();
        seen.sort_unstable();
        assert_eq!(seen, vec![0, 1, 2, 3, 4, 5]);
        assert_ne!(q.order(), &[3, 0, 1, 2, 4, 5]);
    }

    #[test]
    fn manual_and_auto_boundaries_respect_repeat_modes() {
        let mut q = Queue::new(tracks(3), 0, false, 0, RepeatMode::Off);
        assert_eq!(q.manual_target(-1), None);
        assert_eq!(q.manual_target(1), Some(1));
        q.jump_to_order_pos(2);
        assert_eq!(q.manual_target(1), None);
        assert_eq!(q.auto_target(), None);

        q.set_repeat(RepeatMode::One);
        q.jump_to_order_pos(0);
        assert_eq!(q.manual_target(1), Some(1)); // RepeatOne is ignored for manual skips
        assert_eq!(q.auto_target(), Some(0)); // natural end repeats current
        q.jump_to_order_pos(2);
        assert_eq!(q.auto_target(), Some(2));

        q.set_repeat(RepeatMode::All);
        q.jump_to_order_pos(2);
        assert_eq!(q.manual_target(1), Some(0));
        assert_eq!(q.auto_target(), Some(0));
    }

    #[test]
    fn set_shuffle_preserves_current_occurrence_and_restores_natural_order() {
        let mut q = Queue::new(tracks(5), 2, false, 7, RepeatMode::Off);
        q.jump_to_order_pos(3); // track 3
        assert_eq!(q.current_occurrence(), Some(3));
        q.set_shuffle(true, 99);
        assert_eq!(q.current_occurrence(), Some(3));
        assert_eq!(q.current(), Some(&3));
        assert_eq!(q.position(), Some(0));
        q.set_shuffle(false, 0);
        assert_eq!(q.current_occurrence(), Some(3));
        assert_eq!(q.order(), &[0, 1, 2, 3, 4]);
        assert_eq!(q.position(), Some(3));
    }

    #[test]
    fn insert_next_remove_and_move_upcoming_keep_cursor_stable() {
        let mut q = Queue::new(tracks(3), 1, false, 0, RepeatMode::Off);
        q.insert_next(vec![10, 11]);
        assert_eq!(q.order(), &[0, 1, 3, 4, 2]);
        assert_eq!(q.current_occurrence(), Some(1));
        assert!(q.move_upcoming(4, 2));
        assert_eq!(q.order(), &[0, 1, 4, 3, 2]);
        assert!(q.remove_upcoming(4));
        assert_eq!(q.order(), &[0, 1, 3, 2]);
        assert!(!q.remove_upcoming(1)); // current cannot be removed
        assert!(!q.remove_upcoming(0)); // past cannot be removed
    }

    #[test]
    fn clear_next_and_set_upcoming_preserve_history_prefix() {
        let mut q = Queue::new(tracks(4), 1, false, 0, RepeatMode::Off);
        q.clear_next();
        assert_eq!(q.order(), &[0, 1]);
        q.set_upcoming(vec![8, 9]);
        assert_eq!(q.order(), &[0, 1, 4, 5]);
        q.step_manual(1);
        assert_eq!(q.current_occurrence(), Some(4));
        assert_eq!(q.current(), Some(&8));
    }
}
