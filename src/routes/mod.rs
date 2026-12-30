// One file per section of the web UI.

mod account;
mod activity;
mod api_reference;
mod auth;
mod dashboard;
mod databases;
mod domains;
mod files;
mod backups;
mod cron;
mod mail;
mod users;

use crate::http::Router;
use crate::{Handler, Stage, WebRoute};

pub type Routes = Router<WebRoute>;

/// A page for fully signed-in users.
fn get(r: &mut Routes, pattern: &'static str, handler: Handler) {
    r.add("GET", pattern, WebRoute { stage: Stage::Full, handler });
}

/// A form action for fully signed-in users (CSRF-checked by the pipeline).
fn post(r: &mut Routes, pattern: &'static str, handler: Handler) {
    r.add("POST", pattern, WebRoute { stage: Stage::Full, handler });
}

fn add(r: &mut Routes, method: &'static str, pattern: &'static str, stage: Stage, handler: Handler) {
    r.add(method, pattern, WebRoute { stage, handler });
}

pub fn register(r: &mut Routes) {
    auth::register(r);
    dashboard::register(r);
    domains::register(r);
    mail::register(r);
    cron::register(r);
    backups::register(r);
    files::register(r);
    databases::register(r);
    users::register(r);
    activity::register(r);
    account::register(r);
    api_reference::register(r);
}
