//! Are the rows of a frame log single frames, one right after the other? Then the
//! average FPS is their number divided by their own time. The log's clock tells it.

/// A frame that took longer than this is a freeze, and in no average.
pub(crate) const FREEZE_MS: f64 = 1000.0;
/// Frames that took longer than this are counted, and the longest one is told.
pub(crate) const FRAMETIME_CUTOFF_MS: f64 = 200.0;
/// The first rows found in a log are no reading of now if they span more than this.
const FIRST_LOOK_MS: f64 = 10_000.0;

/// How far frame times may be from the clock's steps over such a time.
fn room_ms(time_ms: f64) -> f64 {
    5.0 + time_ms / 100.0
}

/// A row as it stands in the log. A number that is missing or unreadable is NaN.
#[derive(Debug)]
pub(crate) struct FrameRow {
    pub(crate) frametime_ms: f64,
    pub(crate) clock_ms: f64,
    /// What the frame was drawn through. None if the row doesn't tell.
    pub(crate) stream: Option<String>,
}

impl FrameRow {
    /// A frame that belongs in averages and lows.
    pub(crate) fn is_play(&self) -> bool {
        self.frametime_ms > 0.0 && self.frametime_ms <= FREEZE_MS
    }
}

/// What the rows of one tick are worth.
#[derive(Debug)]
pub(crate) struct Look {
    /// Seconds of play and the frames in them. None if the rows can't be trusted to
    /// be single frames.
    pub(crate) covered_s: Option<(f64, f64)>,
    /// The first row that counts. One before it only set the clock.
    pub(crate) first: usize,
    /// The length of each freeze in ms. Not every row over a second is one.
    pub(crate) freezes: Vec<f64>,
}

impl Look {
    /// The average FPS by frames and time.
    pub(crate) fn average(&self) -> Option<f64> {
        let (seconds, frames) = self.covered_s?;
        Some((frames / seconds * 10.0).round() / 10.0)
    }
}

/// The clock of one log, kept from tick to tick.
#[derive(Debug, Default)]
pub(crate) struct FrameClock {
    /// Where the last whole row stands.
    at_ms: Option<f64>,
    /// The stream of the last row. None before any row: the next look is the first.
    stream: Option<Option<String>>,
    /// The next row counts although none stands before it.
    first_counts: bool,
}

impl FrameClock {
    /// For a log that leaves out the first frame, which has nothing to be measured from.
    pub(crate) fn after_the_first_frame() -> Self {
        Self {
            first_counts: true,
            ..Self::default()
        }
    }

    /// Hold the rows read since the last look against the clock.
    pub(crate) fn look(&mut self, rows: &[FrameRow]) -> Look {
        let first_stream = rows.first().map(|row| &row.stream);
        let stream = self.stream.as_ref().or(first_stream);
        let one_stream = rows
            .iter()
            .all(|row| row.stream.is_some() && Some(&row.stream) == stream);

        let first_look = self.stream.is_none();
        let mut begin_ms = None;
        let mut span_ms = 0.0_f64;
        let mut all_whole = true;
        let mut first = 0;
        let mut apart_ms = 0.0;
        // The frames of play: the clock's steps, their own time and their number.
        let (mut steps_ms, mut play_ms, mut frames) = (0.0, 0.0, 0.0);
        let mut freezes = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            if row.stream.is_none() {
                continue; // it doesn't move the clock either
            }
            let (length, clock) = (row.frametime_ms, row.clock_ms);
            if clock.is_finite() {
                span_ms = clock - *begin_ms.get_or_insert(clock);
            }
            let first_counts = std::mem::take(&mut self.first_counts);
            let rises = self.at_ms.is_none_or(|at| clock > at);
            let whole = length.is_finite() && length > 0.0 && clock.is_finite() && rises;
            if !whole {
                all_whole = false;
                self.at_ms = None;
                continue;
            }
            let before = match self.at_ms.replace(clock) {
                Some(at) => at,
                None if first_counts => clock - length,
                None => {
                    first = i + 1;
                    continue;
                }
            };
            let step = clock - before;
            apart_ms += (step - length).abs();
            if length <= FREEZE_MS {
                steps_ms += step;
                play_ms += length;
                frames += 1.0;
            } else if length <= step + room_ms(step) {
                freezes.push(length);
            }
        }
        if let Some(row) = rows.last() {
            self.stream = Some(row.stream.clone());
        }

        let old = first_look && span_ms > FIRST_LOOK_MS;
        let trusted = one_stream && !old;
        if !trusted {
            freezes.clear();
        }
        let fits = all_whole && first < rows.len() && apart_ms <= room_ms(steps_ms);
        if !trusted || !fits {
            return Look {
                covered_s: None,
                first: 0,
                freezes,
            };
        }
        Look {
            covered_s: Some((play_ms / 1000.0, frames)),
            first,
            freezes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How many rows, their frame time and the clock's step in ms, and their stream.
    type Run = (usize, f64, f64, &'static str);

    /// A game on Windows: its rows with the clock of PresentMon.
    struct Game {
        clock: FrameClock,
        at_ms: f64,
    }

    impl Game {
        fn found() -> Self {
            Game {
                clock: FrameClock::after_the_first_frame(),
                at_ms: 5000.0,
            }
        }

        /// The average by frames and time, None only if the look was refused, and the
        /// freezes.
        fn look(&mut self, runs: &[Run]) -> (Option<f64>, Vec<f64>) {
            let mut rows = Vec::new();
            for &(count, frametime_ms, step_ms, stream) in runs {
                for _ in 0..count {
                    self.at_ms += step_ms;
                    rows.push(FrameRow {
                        frametime_ms,
                        clock_ms: self.at_ms,
                        stream: (!stream.is_empty()).then(|| stream.to_owned()),
                    });
                }
            }
            let look = self.clock.look(&rows);
            (look.average(), look.freezes)
        }
    }

    /// One look of a game whose clock a row before it has set.
    fn one_look(runs: &[Run]) -> (Option<f64>, Vec<f64>) {
        let mut game = Game::found();
        game.look(&[(1, 10.0, 10.0, "A")]);
        game.look(runs)
    }

    #[test]
    fn w1_fast_then_slow() {
        let look = one_look(&[(125, 4.0, 4.0, "A"), (25, 20.0, 20.0, "A")]);
        assert_eq!(look, (Some(150.0), vec![]));
    }

    #[test]
    fn w2_slow_then_fast() {
        let look = one_look(&[(25, 20.0, 20.0, "A"), (125, 4.0, 4.0, "A")]);
        assert_eq!(look, (Some(150.0), vec![]));
    }

    #[test]
    fn w3_freeze_of_1500_ms_stands_by_itself() {
        let look = one_look(&[(50, 10.0, 10.0, "A"), (1, 1500.0, 1500.0, "A")]);
        assert_eq!(look, (Some(100.0), vec![1500.0]));
    }

    #[test]
    fn w4_frame_of_900_ms_is_play() {
        let look = one_look(&[(10, 10.0, 10.0, "A"), (1, 900.0, 900.0, "A")]);
        assert_eq!(look, (Some(11.0), vec![]));
    }

    #[test]
    fn w5_look_with_nothing_but_a_freeze() {
        let (average, freezes) = one_look(&[(1, 5000.0, 5000.0, "A")]);
        // Not refused, but no frame in no time has no average.
        assert!(average.is_some_and(f64::is_nan));
        assert_eq!(freezes, [5000.0]);
    }

    #[test]
    fn w6_first_row_of_a_game_counts() {
        let runs = [(1, 900.0, 900.0, "A"), (10, 10.0, 10.0, "A")];
        let look = Game::found().look(&runs);
        assert_eq!(look, (Some(11.0), vec![]));
    }

    #[test]
    fn w7_one_row_of_a_second_stream() {
        let mut game = Game::found();
        let look = game.look(&[(59, 8.0, 8.0, "A")]);
        assert_eq!(look, (Some(125.0), vec![]));
        let look = game.look(&[
            (30, 16.0, 16.0, "A"),
            (1, 4.0, 2.0, "B"),
            (1, 16.0, 14.0, "A"),
            (29, 16.0, 16.0, "A"),
        ]);
        assert_eq!(look, (None, vec![]));
    }

    #[test]
    fn w8_one_row_without_its_stream() {
        let mut game = Game::found();
        let look = game.look(&[(60, 8.0, 8.0, "A")]);
        assert_eq!(look, (Some(125.0), vec![]));
        let look = game.look(&[
            (30, 16.0, 16.0, "A"),
            (1, 16.0, 16.0, ""),
            (29, 16.0, 16.0, "A"),
        ]);
        assert_eq!(look, (None, vec![]));
    }

    #[test]
    fn w9_no_column_for_the_stream() {
        let mut game = Game::found();
        for frametime_ms in [8.0, 16.0] {
            let look = game.look(&[(60, frametime_ms, frametime_ms, "")]);
            assert_eq!(look, (None, vec![]));
        }
    }

    #[test]
    fn w10_freeze_beside_two_streams_is_not_counted() {
        let mut game = Game::found();
        let look = game.look(&[(59, 8.0, 8.0, "A")]);
        assert_eq!(look, (Some(125.0), vec![]));
        let look = game.look(&[
            (30, 16.0, 16.0, "A"),
            (1, 4.0, 2.0, "B"),
            (1, 16.0, 14.0, "A"),
            (28, 16.0, 16.0, "A"),
            (1, 1500.0, 1500.0, "A"),
            (1, 16.0, 16.0, "A"),
        ]);
        assert_eq!(look, (None, vec![]));
    }

    #[test]
    fn w11_one_more_look_after_the_second_stream() {
        let mut game = Game::found();
        let look = game.look(&[(60, 16.0, 16.0, "A"), (1, 4.0, 2.0, "B")]);
        assert_eq!(look, (None, vec![]));
        let look = game.look(&[(60, 16.0, 14.0, "A")]);
        assert_eq!(look, (None, vec![]));
        let look = game.look(&[(30, 16.0, 16.0, "A"), (30, 8.0, 8.0, "A")]);
        assert_eq!(look, (Some(83.3), vec![]));
    }

    #[test]
    fn stream_left_from_a_mixed_look_alone_refuses_the_next_look() {
        let mut game = Game::found();
        let look = game.look(&[(60, 16.0, 16.0, "A"), (1, 4.0, 2.0, "B")]);
        assert_eq!(look, (None, vec![]));
        // Every step fits. By frames and time it would be 62.5.
        let look = game.look(&[(60, 16.0, 16.0, "A")]);
        assert_eq!(look, (None, vec![]));
    }

    #[test]
    fn f7_two_streams_in_one_second() {
        let step = 1000.0 / 130.0;
        let look = one_look(&[(100, 10.0, step, "A"), (30, 100.0 / 3.0, step, "B")]);
        assert_eq!(look, (None, vec![]));
    }

    // In the next three every step fits, and only the stream is wrong.

    #[test]
    fn missing_stream_alone_refuses_a_look_and_its_freeze() {
        let look = one_look(&[
            (10, 10.0, 10.0, "A"),
            (1, 1500.0, 1500.0, "A"),
            (1, 10.0, 10.0, ""),
        ]);
        assert_eq!(look, (None, vec![]));
    }

    #[test]
    fn other_stream_than_before_alone_refuses_a_look_and_its_freeze() {
        let look = one_look(&[(10, 10.0, 10.0, "B"), (1, 1500.0, 1500.0, "B")]);
        assert_eq!(look, (None, vec![]));
    }

    #[test]
    fn mixed_streams_alone_refuse_a_look_and_its_freeze() {
        let look = one_look(&[
            (5, 10.0, 10.0, "A"),
            (1, 10.0, 10.0, "B"),
            (1, 1500.0, 1500.0, "A"),
            (5, 10.0, 10.0, "A"),
        ]);
        assert_eq!(look, (None, vec![]));
    }
}
