//! The routes a socket that was bound to an interface goes by.
//!
//! illumos looks for the route of such a socket among the routes that are bound to the
//! interface, and a route through a router that was added without an interface is bound to
//! none: the socket does not see it. While a `Divert` stands, each such route has a twin
//! that is bound to the interface its router is reached through, so that a socket that was
//! set apart by binding it finds the way the host had. The twins carry a mark, by which a
//! later installation finds what an earlier one left behind.

use std::io;
use std::os::fd::RawFd;
use std::sync::Arc;

use super::Events;
use super::routes;
use crate::routes::{Origin, Route};
use crate::sys::unix::poller::{self, Registration, Source};

/// The mark of the routes this module makes.
const OURS: Origin = Origin::Other(2);

/// What is to be in the system for as long as the twins are kept.
struct Plan {
    /// The interface that takes the traffic, whose routes need no twins.
    excluded: u32,
}

impl Plan {
    /// Gives every route through a router that is bound to no interface its twin, and
    /// removes the twins of routes that are gone.
    fn reconcile(&self) -> io::Result<()> {
        for found in routes::bound()? {
            let route = &found.route;
            let (Some(gateway), Some(link)) = (route.gateway, route.link) else {
                continue;
            };
            if found.unbound && !found.bound && link != self.excluded {
                let mut twin = Route::new(route.destination).gateway(gateway).link(link);
                twin.kind = route.kind;
                twin.origin = OURS;
                match routes::add(&twin) {
                    Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
                    _ => {}
                }
            } else if found.bound && !found.unbound && route.origin == OURS {
                gone(routes::remove_bound(route))?;
            }
        }
        Ok(())
    }
}

/// A thing that is no longer there needs no removing.
fn gone(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Removes every twin, those of an earlier installation too.
fn clear() -> io::Result<()> {
    for found in routes::bound()?.iter().filter(|found| found.bound && found.route.origin == OURS && found.route.gateway.is_some()) {
        gone(routes::remove_bound(&found.route))?;
    }
    Ok(())
}

/// Looks at the routes again whenever a route, an address or an interface changed.
struct Keeper {
    events: Events,
    plan: Arc<Plan>,
}

impl Source for Keeper {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        if self.events.drain()? {
            // What cannot be put right now is tried again at the next change.
            let _ = self.plan.reconcile();
        }
        Ok(())
    }

    fn fail(&mut self, _error: &io::Error) {}
}

/// The twins, for as long as they are kept.
pub(crate) struct Twins {
    registration: Registration,
}

impl Twins {
    /// Makes the twins, in place of those an earlier installation left, and keeps them as
    /// the routes of the host change. `excluded` is the interface that takes the traffic.
    pub fn install(excluded: u32) -> io::Result<Twins> {
        clear()?;
        let plan = Arc::new(Plan { excluded });
        // Listening begins before the first look at the routes, so that no change falls
        // between the two.
        let events = Events::new()?;
        if let Err(error) = plan.reconcile() {
            let _ = clear();
            return Err(error);
        }
        Ok(Twins { registration: poller::register(Keeper { events, plan })? })
    }

    pub fn remove(self) -> io::Result<()> {
        // Nothing puts the twins back once the keeper is gone.
        drop(self.registration);
        clear()
    }
}
