//! A paced worker's nearest deadline. Keep an existing earlier timer: an occasional
//! early wakeup costs less than updating a kernel timer on every I/O batch.
use super::*;
use crate::clock::Instant;

pub const TIMER: u64 = u64::MAX - 1;
pub const UPDATE: u64 = u64::MAX - 2;
pub const SHUTDOWN: u64 = u64::MAX - 3;

pub fn is_control(ud: u64) -> bool {
    matches!(ud, TIMEOUT_USER_DATA | TIMER | UPDATE | SHUTDOWN)
}

#[derive(Default)]
pub struct Wait {
    timespec: Box<types::Timespec>,
    armed: Option<Instant>,
}

impl Wait {
    pub fn subscribe(
        &self,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
    ) -> Result<()> {
        let entry = opcode::PollAdd::new(
            types::Fd(crate::shutdown::notification_fd()?),
            libc::POLLIN as u32,
        )
        .build()
        .user_data(SHUTDOWN);
        push_sqe(submitter, sq, entry)
    }

    /// Call at most once between submissions. The allocation outlives the ring;
    /// the kernel copies this timespec when it consumes the SQE.
    // Keep the absent-deadline path in the caller. Unlimited admission must
    // not call the shared timer machinery just to discover there is no timer.
    #[inline(always)]
    pub fn arm(
        &mut self,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let Some(deadline) = deadline else {
            return Ok(());
        };
        self.arm_deadline(submitter, sq, deadline)
    }

    fn arm_deadline(
        &mut self,
        submitter: &Submitter<'_>,
        sq: &mut squeue::SubmissionQueue<'_>,
        deadline: Instant,
    ) -> Result<()> {
        if self.armed.is_some_and(|old| old <= deadline) {
            return Ok(());
        }
        // minstant has a different epoch from CLOCK_MONOTONIC. Translate only
        // when arming/updating, never on the ordinary no-deadline hot path.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
            return Err(std::io::Error::last_os_error()).context("read timer clock");
        }
        // Read the kernel clock first: preemption between the two reads may
        // wake us early, but must never extend a deadline by that pause.
        let remaining = deadline.saturating_duration_since(Instant::now());
        let absolute = Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32).saturating_add(remaining);
        *self.timespec = types::Timespec::from(absolute);
        let entry = if self.armed.is_some() {
            opcode::TimeoutUpdate::new(TIMER, &*self.timespec)
                .flags(types::TimeoutFlags::ABS)
                .build()
                .user_data(UPDATE)
        } else {
            opcode::Timeout::new(&*self.timespec)
                .flags(types::TimeoutFlags::ABS)
                .build()
                .user_data(TIMER)
        };
        push_sqe(submitter, sq, entry)?;
        self.armed = Some(deadline);
        Ok(())
    }

    // Ordinary I/O must not call into timer/error handling on every CQE.
    #[inline(always)]
    pub fn completion(&mut self, ud: u64, result: i32) -> Result<bool> {
        if !matches!(ud, TIMER | UPDATE | SHUTDOWN) {
            return Ok(false);
        }
        self.control_completion(ud, result)?;
        Ok(true)
    }

    #[cold]
    fn control_completion(&mut self, ud: u64, result: i32) -> Result<()> {
        match ud {
            TIMER => {
                self.armed = None;
                if !matches!(result, 0) && result != -libc::ETIME && result != -libc::ECANCELED {
                    return Err(std::io::Error::from_raw_os_error(-result)).context("worker timer");
                }
            }
            UPDATE => {
                // Expiry can win the update race. Its original TIMER CQE still
                // clears `armed`; the next turn installs the current deadline.
                if result != 0
                    && result != -libc::ENOENT
                    && result != -libc::EALREADY
                    && result != -libc::ECANCELED
                {
                    return Err(std::io::Error::from_raw_os_error(-result))
                        .context("update worker timer");
                }
            }
            SHUTDOWN => {
                if result < 0 && result != -libc::ECANCELED {
                    return Err(std::io::Error::from_raw_os_error(-result))
                        .context("shutdown notification");
                }
            }
            _ => unreachable!("control completion requires a control tag"),
        }
        Ok(())
    }
}

/// No polling timeout: I/O, a deadline CQE or shutdown wakes the worker.
pub fn submit(submitter: &Submitter<'_>, batch: Batch) -> Result<()> {
    let want = batch.completions;
    let mut args = types::SubmitArgs::new();
    if want > 1 {
        args = args.min_wait_usec(batch.linger);
    }
    match submitter.submit_with_args(want, &args) {
        Ok(_) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ETIME) | Some(libc::EINTR)) => Ok(()),
        Err(e) => Err(e).context("wait for worker events"),
    }
}

pub fn earlier(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_update_expiry_and_rearm_preserve_notifications() {
        let mut timer = Wait::default();
        let mut ring = super::super::build_ring(32).unwrap();
        let (submitter, mut sq, mut cq) = ring.split();
        let late = Instant::now() + Duration::from_secs(30);
        timer.arm(&submitter, &mut sq, Some(late)).unwrap();
        sq.sync();
        submitter.submit().unwrap();
        sq.sync();
        timer
            .arm(&submitter, &mut sq, Some(late + Duration::from_secs(1)))
            .unwrap();
        timer.arm(&submitter, &mut sq, None).unwrap();
        assert!(
            sq.is_empty(),
            "later or absent deadlines retain the earlier timer"
        );
        timer
            .arm(&submitter, &mut sq, Some(Instant::now()))
            .unwrap();
        sq.sync();
        let mut timer_cqes = 0;
        let mut updates = 0;
        for _ in 0..10 {
            super::super::submit_and_wait_timeout(
                &submitter,
                Duration::from_millis(100),
                crate::uring::Batch::SINGLE,
            )
            .unwrap();
            cq.sync();
            for cqe in &mut cq {
                assert!(timer.completion(cqe.user_data(), cqe.result()).unwrap());
                timer_cqes += usize::from(cqe.user_data() == TIMER);
                updates += usize::from(cqe.user_data() == UPDATE);
            }
            if timer_cqes == 1 && updates == 1 {
                break;
            }
        }
        assert_eq!((timer_cqes, updates), (1, 1));
        assert!(timer.armed.is_none());
        sq.sync();
        timer
            .arm(&submitter, &mut sq, Some(Instant::now()))
            .unwrap();
        sq.sync();
        // A wait may return without a CQE (e.g. EINTR). As in the worker,
        // re-enter until the notification arrives, with a fixed test bound.
        let end = std::time::Instant::now() + Duration::from_secs(1);
        let mut events = Vec::new();
        while events.is_empty() && std::time::Instant::now() < end {
            super::super::submit_and_wait_timeout(
                &submitter,
                end.saturating_duration_since(std::time::Instant::now()),
                crate::uring::Batch::SINGLE,
            )
            .unwrap();
            cq.sync();
            events.extend((&mut cq).map(|cqe| (cqe.user_data(), cqe.result())));
        }
        assert_eq!(events, vec![(TIMER, -libc::ETIME)]);
    }

    #[test]
    fn expiry_winning_an_update_does_not_lose_the_next_deadline() {
        let mut timer = Wait::default();
        let old = Instant::now();
        timer.armed = Some(old);
        assert!(timer.completion(UPDATE, -libc::ENOENT).unwrap());
        assert_eq!(timer.armed, Some(old));
        assert!(timer.completion(TIMER, -libc::ETIME).unwrap());
        assert!(timer.armed.is_none());
        assert!(!timer.completion(0, 0).unwrap());
        assert!(timer.completion(TIMER, -libc::EINVAL).is_err());
        assert!(timer.completion(UPDATE, -libc::EINVAL).is_err());
    }
}
