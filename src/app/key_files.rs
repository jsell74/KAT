//! Flipper key files in the app (`docs/flipper_key_files.md`).
//!
//! - **Load**: a `.sub` without `RAW_Data` (`:load`, the load browser, the startup import) is a
//!   decoded key. The importer (`app/files.rs`) rebuilds its decode with the protocol's
//!   `from_flipper_key` (`crate::export::flipper::capture_from_key`): a capture with the protocol
//!   and fields, the file's frequency and preset, no raw pairs, and EncoderCapable when the encoder
//!   can transmit it.
//! - **Signal menu**: captures without raw pairs (key files, `.fob` files saved without pairs)
//!   cannot be replayed, exported as RAW `.sub` or timing-analysed, so those actions are hidden
//!   ([`App::adjust_signal_actions`]); TX Lock/Unlock/Trunk/Panic and "Send next code" re-encode
//!   from the fields and work as for any capture. A HiTag2 remote KAT can only replay (its key
//!   unknown) is the exception: no car commands, and Replay sends its encoder's rebuild of the
//!   captured frame. "Export Flipper key" appears for every capture whose protocol writes key
//!   files.
//! - **Export**: [`App::export_flipper_key`] / [`App::complete_flipper_key_export`] write
//!   `<name>_key.sub` (so it does not take the RAW export's name) with the protocol's
//!   `to_flipper_key` (its reference's `serialize`), never over an existing file.
//! - **Push to Flipper**: the signal-menu action and `:pushflipper` both call
//!   [`App::push_all_visible_to_flipper`]: every capture the list shows goes to `/ext/subghz/…`
//!   over USB (one crypto key `.sub` per remote, further presses as RAW). Single-capture push is
//!   [`App::push_to_flipper`]. Before writing the Flipper files, Push also flushes any known
//!   HiTag2 / KeeLoq `BF_<serial>` crypto key to the local config
//!   (`hitag2_keys.txt` / `keeloq_mfcodes_user`) so a key only in session/UI is persisted, then
//!   mirrors `hitag2_keys.txt` onto the Flipper at [`crate::radio::FLIPPER_HITAG2_KEYS`]
//!   (`/ext/subghz/assets/hitag2_keys.txt`, overwrite). SD filenames are
//!   `Protocol_SERIAL_key.sub` / `Protocol_SERIAL_RAW.sub` (stable overwrite).
//!   Bluetooth file transfer is not used; USB is the path KAT already uses.
//! - **Auto local `.sub`**: on every decoded capture (RX / import / session restore, and again
//!   when a HiTag2/KeeLoq key is recovered), [`auto_export_sub_locally`] writes the same bytes
//!   under `{export_directory}/auto/` (default `~/.config/KAT/exports/auto`), overwrite per remote,
//!   Flipper not required.

use anyhow::Result;
use std::path::Path;

use super::{App, ExportFormat, InputMode, RadioDevice, SignalAction};
use super::files::safe_stem;
use super::hitag2_bf::{self, Hitag2KeyReport};
use crate::capture::{Capture, CaptureStatus};
use crate::export::flipper;
use crate::protocols::hitag2_keys::{self, KeyOrder};
use crate::protocols::keeloq_common::keeloq_keystore;
use crate::protocols::ProtocolRegistry;
use crate::radio::devices::RadioKind;
use crate::radio::{FLIPPER_HITAG2_KEYS, SUBGHZ_DIR};

/// Identity of the crypto remote for Flipper push dedupe (one key file per HiTag2 UID / KeeLoq
/// serial). `None` = no stable crypto id (still push, but do not collapse with others).
fn flipper_crypto_remote_id(capture: &Capture) -> Option<String> {
    if let Ok(frame) = hitag2_bf::frame_of(capture) {
        return Some(format!("hitag2:{:08X}", frame.uid));
    }
    capture.serial.map(|s| format!("serial:{s:08X}"))
}

/// Serial/UID hex for Flipper filenames (stable per remote). Falls back to capture id.
fn flipper_remote_id_hex(capture: &Capture) -> String {
    if let Ok(frame) = hitag2_bf::frame_of(capture) {
        format!("{:08X}", frame.uid)
    } else if let Some(s) = capture.serial {
        format!("{s:08X}")
    } else {
        format!("{:02}", capture.id)
    }
}

/// Flipper SD stem: `Protocol_SERIAL` (safe for FAT). Same remote → same stem → overwrite.
fn flipper_push_stem(capture: &Capture) -> String {
    // Spaces → `_` so Flipper/FAT names stay one token (e.g. `Kia_V0_067BD75B`).
    let proto = safe_stem(&capture.protocol_name().replace([' ', '/'], "_"));
    format!("{proto}_{}", flipper_remote_id_hex(capture))
}

/// Bytes to store in `hitag2_keys.txt` for a UI/session [`hitag2_keys::ShownKey`].
fn hitag2_file_key_bytes(shown: hitag2_keys::ShownKey) -> [u8; 6] {
    match shown.order {
        KeyOrder::FiatBcm => shown.fiat_order().unwrap_or(shown.standard),
        KeyOrder::Standard => shown.standard,
    }
}

/// Subfolder under the configured export directory for automatic `.sub` writes on decode
/// (`~/.config/KAT/exports/auto` by default).
pub const AUTO_SUB_DIR: &str = "auto";

/// Write a Flipper-format `.sub` for a decoded capture under `{export_dir}/auto/`
/// (`Protocol_SERIAL_key.sub` or `_RAW.sub`, same stem as Push; overwrite). Independent of Flipper
/// USB. Hitag2 Key lines stay doctor Standard via `to_flipper_key`. `None` when Unknown / nothing
/// to write; `Some` is a short note (ok or error).
pub(super) fn auto_export_sub_locally(
    capture: &Capture,
    protocols: &ProtocolRegistry,
    export_dir: &Path,
) -> Option<String> {
    if capture.status == CaptureStatus::Unknown || capture.protocol.is_none() {
        return None;
    }
    let (bytes, sd_path, kind) = flipper_push_payload(capture, protocols, true).ok()?;
    let name = sd_path.rsplit('/').next()?;
    let dir = export_dir.join(AUTO_SUB_DIR);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return Some(format!("auto .sub not saved ({e})"));
    }
    let path = dir.join(name);
    match std::fs::write(&path, &bytes) {
        Ok(()) => {
            tracing::info!("Auto-exported {kind} .sub → {}", path.display());
            Some(format!("{kind} → {}", path.display()))
        }
        Err(e) => Some(format!("auto .sub not saved ({e})")),
    }
}

/// Flush known crypto keys for `capture` to the local config dir (idempotent, uncapped).
/// HiTag2 → `hitag2_keys.txt` when [`hitag2_keys::shown_key`] finds one (embedded, recovered, or
/// saved — not only after Push / Hell); KeeLoq recovered → `keeloq_mfcodes_user` as `BF_<serial>`.
/// Returns a short note when something was written or failed; `None` when there was nothing to do.
pub(super) fn persist_crypto_keys_locally(capture: &Capture, config_dir: &Path) -> Option<String> {
    let mut notes = Vec::new();

    if let Ok(frame) = hitag2_bf::frame_of(capture) {
        let to_save = hitag2_keys::shown_key(capture.protocol_name(), &capture.decoded_signal())
            .map(|shown| (hitag2_file_key_bytes(shown), shown.epoch))
            .or_else(|| {
                hitag2_keys::find(frame.uid).and_then(|r| r.key.map(|key| (key, r.epoch)))
            });
        if let Some((key, epoch)) = to_save {
            match hitag2_keys::save_key(config_dir, frame.uid, key, epoch) {
                Ok(path) => notes.push(format!("HiTag2 key → {}", path.display())),
                Err(e) => notes.push(format!("HiTag2 key not saved locally ({e})")),
            }
        }
    }

    if let Some(serial) = capture.serial {
        let name = format!("BF_{serial:07X}");
        if let Some(entry) = keeloq_keystore().iter().find(|e| e.name == name) {
            match crate::keystore::append_user_key(config_dir, &name, entry.learning, entry.key) {
                Ok(path) => notes.push(format!("{name} → {}", path.display())),
                Err(e) => notes.push(format!("{name} not saved locally ({e})")),
            }
        }
    }

    (!notes.is_empty()).then(|| notes.join("; "))
}

/// Bytes and SD path for a capture pushed to `/ext/subghz` (key file preferred, else RAW).
/// `allow_key_file`: when false, never write a Flipper key `.sub` (used so `:pushflipper` does not
/// push the same crypto key once per press of the same remote — only the first keeps the key file).
/// Key `.sub` bytes come from live `to_flipper_key` / `hitag2_keys` (no stale memo): after re-recover
/// the Hitag2 Key line is the new key. Fiat V1/V2 write that line in **doctor Standard** order
/// (not the Fiat/cipher bytes stored in `hitag2_keys.txt`); the assets mirror stays file-order.
/// Filenames are `Protocol_SERIAL[_key|_RAW].sub` so the path is stable per remote (overwrite).
fn flipper_push_payload(
    capture: &Capture,
    protocols: &ProtocolRegistry,
    allow_key_file: bool,
) -> Result<(Vec<u8>, String, &'static str), String> {
    let (bytes, kind) = match (allow_key_file, flipper::capture_flipper_key(capture, protocols)) {
        (true, Some(key)) => (key.to_text().into_bytes(), "key"),
        (_, _) if capture.has_raw_data() => flipper::flipper_sub_text(capture)
            .map(|text| (text.into_bytes(), "RAW"))
            .map_err(|e| format!("Could not build .sub: {e:#}"))?,
        (false, Some(_)) => {
            return Err(format!(
                "{}: crypto key already pushed for this remote (skipped duplicate key .sub)",
                capture.protocol_name()
            ));
        }
        (_, None) => {
            return Err(format!(
                "{} has no Flipper key file and no raw pairs to push",
                capture.protocol_name()
            ));
        }
    };
    let stem = flipper_push_stem(capture);
    let name = match kind {
        "key" => format!("{stem}_key.sub"),
        // One RAW slot per remote (latest press overwrites); unknown without serial uses capture id in stem.
        _ => format!("{stem}_RAW.sub"),
    };
    Ok((bytes, format!("{SUBGHZ_DIR}/{name}"), kind))
}

/// The signal menu for a capture: without raw pairs no Replay, no RAW `.sub` export and no timing
/// analysis (they need the pairs); "Export Flipper key" right after the RAW export's place (or
/// the `.fob` export's) when `key_file` (the protocol writes the capture as a key file).
/// `push_flipper`: a Flipper Zero is plugged in, so "Push all to Flipper" is offered (bulk push of
/// every visible capture, same as `:pushflipper` — not only the selected frame).
pub(super) fn fit_signal_actions(
    actions: &mut Vec<SignalAction>,
    has_raw: bool,
    key_file: bool,
    push_flipper: bool,
) {
    if !has_raw {
        actions.retain(|a| !matches!(a, SignalAction::Replay | SignalAction::ExportFlipper | SignalAction::Analyze));
    }
    if key_file {
        let at = actions
            .iter()
            .position(|a| matches!(a, SignalAction::ExportFlipper))
            .or_else(|| actions.iter().position(|a| matches!(a, SignalAction::ExportFob)))
            .map_or(actions.len(), |i| i + 1);
        actions.insert(at, SignalAction::ExportFlipperKey);
    }
    if push_flipper {
        // After the last Flipper export action (key file preferred over RAW).
        let at = actions
            .iter()
            .rposition(|a| {
                matches!(
                    a,
                    SignalAction::ExportFlipperKey | SignalAction::ExportFlipper | SignalAction::ExportFob
                )
            })
            .map_or(actions.len(), |i| i + 1);
        actions.insert(at, SignalAction::PushToFlipper);
    }
}

/// Whether the capture's encoder produces a frame from its stored fields (what TX uses).
pub(super) fn encoder_works(registry: &ProtocolRegistry, capture: &Capture) -> bool {
    let d = capture.decoded_signal();
    capture
        .protocol
        .as_deref()
        .and_then(|p| registry.get(p))
        .is_some_and(|p| p.supports_encoding() && p.encode(&d, d.button.unwrap_or(0)).is_some())
}

/// A capture from a `.fob` saved without raw pairs keeps "EncoderCapable" only when its encoder
/// produces a frame from the stored fields (TX needs nothing else); otherwise it is Decoded.
pub(super) fn fit_encoder_status(registry: &ProtocolRegistry, capture: &mut Capture) {
    if !capture.has_raw_data() && capture.status == CaptureStatus::EncoderCapable && !encoder_works(registry, capture) {
        capture.status = CaptureStatus::Decoded;
    }
}

/// Whether the capture is decoded enough that a crypto-key action could apply.
pub(super) fn show_key_decoded(capture: &Capture) -> bool {
    matches!(
        capture.status,
        CaptureStatus::Decoded | CaptureStatus::EncoderCapable
    ) && capture.protocol.is_some()
}

/// Whether "Delete key" is offered: a HiTag2 UID key in `hitag2_keys`, or a KeeLoq `BF_<serial>`.
pub(super) fn delete_key_offered(capture: &Capture) -> bool {
    if let Ok(frame) = hitag2_bf::frame_of(capture) {
        if hitag2_keys::find(frame.uid).and_then(|r| r.key).is_some() {
            return true;
        }
    }
    if let Some(serial) = capture.serial {
        let name = format!("BF_{serial:07X}");
        if keeloq_keystore().iter().any(|e| e.name == name) {
            return true;
        }
    }
    false
}

/// KeeLoq manufacturer / recovered (`BF_<serial>`) key line, if the keystore has it.
fn keeloq_key_line(capture: &Capture) -> Option<String> {
    if let Some(serial) = capture.serial {
        let name = format!("BF_{serial:07X}");
        if let Some(e) = keeloq_keystore().iter().find(|e| e.name == name) {
            return Some(format!("KeeLoq recovered key {name}: {:016X}", e.key));
        }
    }
    let proto = capture.protocol.as_deref()?;
    let mf = proto.strip_prefix("KeeLoq (")?.strip_suffix(')')?;
    if mf.eq_ignore_ascii_case("Unknown") {
        return None;
    }
    let e = keeloq_keystore().iter().find(|e| e.name == mf)?;
    Some(format!("KeeLoq manufacturer key ({mf}): {:016X}", e.key))
}

/// Status-line text for "Show key": **crypto** keys only (KeeLoq manufacturer / `BF_`, HiTag2).
/// Never the Flipper `Key:` / Key/Data frame (that is the rolling code and changes every press).
pub(super) fn capture_crypto_key_status_text(capture: &Capture) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(line) = keeloq_key_line(capture) {
        parts.push(line);
    }
    if let Some(shown) = hitag2_keys::shown_key(capture.protocol_name(), &capture.decoded_signal()) {
        parts.push(format!("HiTag2: {}", hitag2_keys::hex(&shown.standard, "")));
        if let Some(fiat) = shown.fiat_order() {
            parts.push(format!("Fiat order: {}", hitag2_keys::hex(&fiat, "")));
        }
    }
    (!parts.is_empty()).then(|| format!("#{:02} {}: {}", capture.id, capture.protocol_name(), parts.join(" · ")))
}

impl App {
    /// Whether the capture's protocol writes it as a Flipper key file.
    pub fn can_export_flipper_key(&self, capture: &Capture) -> bool {
        flipper::capture_flipper_key(capture, &self.protocols).is_some()
    }

    /// True when KAT already knows this remote's **crypto** key (HiTag2 / KeeLoq manufacturer or
    /// `BF_`). Flipper `Key:` / Key/Data alone does not count — that is the rolling frame.
    pub(super) fn crypto_key_known(&self, c: &Capture) -> bool {
        if !show_key_decoded(c) {
            return false;
        }
        keeloq_key_line(c).is_some() || self.hitag2_shown_key(c).is_some()
    }

    /// Insert "Show key" / "Delete key" just before "Delete signal" when a crypto key is known.
    pub(super) fn insert_key_menu_actions(&self, actions: &mut Vec<SignalAction>) {
        let Some(c) = self.signal_menu_capture() else { return };
        let at = actions
            .iter()
            .position(|a| matches!(a, SignalAction::Delete))
            .unwrap_or(actions.len());
        let mut insert_at = at;
        if self.crypto_key_known(c) && !actions.iter().any(|a| matches!(a, SignalAction::ShowKey)) {
            actions.insert(insert_at, SignalAction::ShowKey);
            insert_at += 1;
        }
        if delete_key_offered(c) && !actions.iter().any(|a| matches!(a, SignalAction::DeleteKey)) {
            actions.insert(insert_at, SignalAction::DeleteKey);
        }
    }

    /// "Show key": the remote's crypto key (HiTag2 overlay, or KeeLoq manufacturer / `BF_` on the
    /// status line). Never the Flipper rolling-code `Key:` bytes.
    pub fn show_capture_key(&mut self, id: u32) {
        let Some(capture) = self.captures.iter().find(|c| c.id == id).cloned() else {
            self.last_error = Some(format!("Capture #{id:02} not found"));
            return;
        };
        if let (Ok(frame), Some(shown)) = (
            hitag2_bf::frame_of(&capture),
            self.hitag2_shown_key(&capture),
        ) {
            self.hitag2_key_report = Some(Hitag2KeyReport {
                uid: frame.uid,
                remote: frame.remote,
                key: shown,
                took: "already known".to_string(),
                saved: "from hitag2_keys / this session".to_string(),
                captures: 1,
            });
            self.overlay_scroll = 0;
            self.input_mode = InputMode::Hitag2Key;
            self.status_message = Some(format!(
                "HiTag2 key of remote {:08X}: {}",
                frame.uid,
                hitag2_keys::hex(&shown.standard, "")
            ));
            return;
        }
        if let Some(text) = capture_crypto_key_status_text(&capture) {
            self.status_message = Some(text);
            return;
        }
        // Still searching, or no crypto key yet — do not show the rolling frame as a "key".
        if self.key_search_runs_for(capture.id)
            || self.hitag2_bf_job.as_ref().is_some_and(|j| {
                hitag2_bf::frame_of(&capture).is_ok_and(|f| f.uid == j.uid)
            })
            || self.keeloq_bf_job.as_ref().is_some_and(|j| capture.serial == Some(j.serial))
        {
            self.status_message = Some(format!(
                "#{:02} {}: crypto key not ready yet — recovery still running",
                capture.id,
                capture.protocol_name()
            ));
        } else {
            self.status_message = Some(format!(
                "#{:02} {}: no crypto key yet (use Recover key; Flipper Key/Data is the rolling code, not the crypto key)",
                capture.id,
                capture.protocol_name()
            ));
        }
    }

    /// "Delete key": drop the saved HiTag2 / KeeLoq `BF_<serial>` key for this remote (not the
    /// capture row). Embedded manufacturer keys stay.
    pub fn delete_capture_key(&mut self, id: u32) {
        let Some(capture) = self.captures.iter().find(|c| c.id == id).cloned() else {
            self.last_error = Some(format!("Capture #{id:02} not found"));
            return;
        };
        let mut done: Vec<String> = Vec::new();

        if let Ok(frame) = hitag2_bf::frame_of(&capture) {
            if hitag2_keys::forget_key(frame.uid) {
                done.push(format!("HiTag2 UID {:08X}", frame.uid));
                for c in self.captures.iter_mut() {
                    if hitag2_bf::frame_of(c).is_ok_and(|f| f.uid == frame.uid) {
                        c.key_recovery = None;
                    }
                }
                self.hitag2_key_memo.set(None);
                self.hitag2_offer_memo.set(None);
            }
        }

        if let Some(serial) = capture.serial {
            let name = format!("BF_{serial:07X}");
            let removed = crate::protocols::keeloq_common::remove_keeloq_keys(&[name.as_str()]);
            let file_removed = crate::keystore::remove_user_keys(self.storage.config_dir(), &[name.as_str()])
                .unwrap_or(0);
            if removed > 0 || file_removed > 0 {
                done.push(name.clone());
                for c in self.captures.iter_mut() {
                    if c.serial == Some(serial) {
                        c.key_recovery = None;
                    }
                }
            }
        }

        if done.is_empty() {
            self.last_error = Some(
                "No saved key to delete for this signal (only HiTag2 UID keys and KeeLoq BF_<serial> recovered keys)"
                    .to_string(),
            );
        } else {
            self.status_message = Some(format!(
                "Deleted key{}: {} (signal kept — use Delete signal to remove the capture)",
                if done.len() == 1 { "" } else { "s" },
                done.join(", ")
            ));
        }
    }

    /// Fit the signal menu to its capture: without raw pairs, no Replay, no RAW `.sub` export and
    /// no Analyze; "Export Flipper key" (after the RAW export's place) when the protocol writes key
    /// files; "Push to Flipper" when a Flipper is available. The menu's capture, not the list
    /// selection: under a filter the selection can move while the menu is open.
    pub(super) fn adjust_signal_actions(&self, actions: &mut Vec<SignalAction>) {
        if let Some(c) = self.signal_menu_capture() {
            let replay = actions.contains(&SignalAction::Replay);
            let push = self.radios.iter().any(|r| r.kind() == RadioKind::Flipper);
            fit_signal_actions(actions, c.has_raw_data(), self.can_export_flipper_key(c), push);
            // Without pulses, a remote KAT can only replay keeps Replay: its encoder rebuilds the
            // captured frame (app.rs `replay_from_fields`).
            if replay && !c.has_raw_data() && super::replay_from_fields(&self.protocols, c).is_some() {
                actions.insert(0, SignalAction::Replay);
            }
        }
    }

    /// The Flipper to push files to: the TX radio when it is a Flipper, else the first Flipper.
    fn flipper_for_push(&mut self) -> Option<&mut crate::radio::FlipperController> {
        let prefer = self.tx_radio().filter(|&i| self.radios[i].kind() == RadioKind::Flipper);
        let i = prefer.or_else(|| self.radios.iter().position(|r| r.kind() == RadioKind::Flipper))?;
        match &mut self.radios[i].device {
            RadioDevice::Flipper(f) => Some(f),
            _ => None,
        }
    }

    fn no_flipper_for_push_msg() -> String {
        "No Flipper Zero on USB (close qFlipper, plug it in, then :radios). \
         Bluetooth push is not supported on macOS."
            .to_string()
    }

    /// Write prepared `.sub` bytes to `path` on the Flipper SD card.
    fn write_push_to_flipper(&mut self, path: &str, bytes: &[u8]) -> Result<(), String> {
        let Some(flipper) = self.flipper_for_push() else {
            return Err(Self::no_flipper_for_push_msg());
        };
        flipper.write_sd_file(path, bytes).map_err(|e| format!("Push to Flipper failed: {e:#}"))
    }

    /// After a local flush: overwrite Flipper `subghz/assets/hitag2_keys.txt` with the **entire**
    /// local config file (byte-for-byte mirror). No max / eviction / truncation — every UID line
    /// in `~/.config/KAT/hitag2_keys.txt` is written. `Ok(None)` when there is no local file yet.
    fn push_hitag2_keys_file_to_flipper(&mut self) -> Result<Option<String>, String> {
        let local = self.storage.config_dir().join(hitag2_keys::FILE_NAME);
        let bytes = match std::fs::read(&local) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!("Could not read local {}: {e}", local.display()));
            }
        };
        // Full file → Flipper assets (write_sd_file removes then write_chunk; no line limit).
        self.write_push_to_flipper(FLIPPER_HITAG2_KEYS, &bytes)?;
        Ok(Some(format!(
            "hitag2_keys.txt → {FLIPPER_HITAG2_KEYS} ({} bytes, full mirror)",
            bytes.len()
        )))
    }

    /// Push one capture's Flipper key file (preferred) or RAW `.sub` onto the Flipper's SD card
    /// at `/ext/subghz/<Protocol_SERIAL>.sub` over USB. Flushes known HiTag2 / KeeLoq `BF_` keys to
    /// the local config first, then mirrors `hitag2_keys.txt` onto Flipper assets. The TX menu and
    /// `:pushflipper` use the bulk path.
    #[allow(dead_code)]
    pub fn push_to_flipper(&mut self, id: u32) {
        let Some(capture) = self.captures.iter().find(|c| c.id == id).cloned() else {
            self.last_error = Some(format!("Capture #{id:02} not found"));
            return;
        };
        let local = persist_crypto_keys_locally(&capture, self.storage.config_dir());
        // Drop UI memos so Flipper key bytes see a freshly flushed hitag2_keys entry.
        self.hitag2_key_memo.set(None);
        self.hitag2_offer_memo.set(None);
        let (bytes, path, kind) = match flipper_push_payload(&capture, &self.protocols, true) {
            Ok(v) => v,
            Err(e) => {
                self.last_error = Some(e);
                return;
            }
        };
        match self.write_push_to_flipper(&path, &bytes) {
            Ok(()) => {
                let mut msg = format!("Pushed {kind} .sub to Flipper {path} (USB)");
                if let Some(local) = local {
                    msg.push_str(" · ");
                    msg.push_str(&local);
                }
                match self.push_hitag2_keys_file_to_flipper() {
                    Ok(Some(note)) => {
                        msg.push_str(" · ");
                        msg.push_str(&note);
                        self.status_message = Some(msg);
                    }
                    Ok(None) => self.status_message = Some(msg),
                    Err(e) => {
                        msg.push_str(" · hitag2_keys.txt not updated on Flipper");
                        self.status_message = Some(msg);
                        self.last_error = Some(e);
                    }
                }
            }
            Err(e) => self.last_error = Some(e),
        }
    }

    /// `:pushflipper`: push every capture the list shows (filter + Unknown setting) to
    /// `/ext/subghz` over USB. One Flipper **key** `.sub` (with crypto key) per remote; further
    /// presses of the same remote go as RAW when possible, so the same HiTag2/KeeLoq key is not
    /// written many times. Known crypto keys are flushed to the local config first, then
    /// `hitag2_keys.txt` is mirrored to Flipper assets. Skips ones with neither a key file nor
    /// raw pairs.
    pub fn push_all_visible_to_flipper(&mut self) {
        if self.flipper_for_push().is_none() {
            self.last_error = Some(Self::no_flipper_for_push_msg());
            return;
        }
        let view = self.visible_captures();
        if view.is_empty() {
            self.status_message = Some("No captures to push (the list is empty)".to_string());
            return;
        }
        let config_dir = self.storage.config_dir().to_path_buf();
        let mut local_notes = 0usize;
        for &i in &view {
            if let Some(c) = self.captures.get(i) {
                if persist_crypto_keys_locally(c, &config_dir).is_some() {
                    local_notes += 1;
                }
            }
        }
        self.hitag2_key_memo.set(None);
        self.hitag2_offer_memo.set(None);
        let mut key_remotes = std::collections::HashSet::<String>::new();
        let jobs: Vec<(u32, Result<(Vec<u8>, String, &'static str), String>)> = view
            .iter()
            .filter_map(|&i| {
                let c = self.captures.get(i)?;
                let allow_key = match flipper_crypto_remote_id(c) {
                    Some(id) => key_remotes.insert(id),
                    None => true,
                };
                Some((c.id, flipper_push_payload(c, &self.protocols, allow_key)))
            })
            .collect();
        let skip = jobs.iter().filter(|(_, r)| r.is_err()).count();
        let mut ok = 0usize;
        let mut failed: Vec<String> = Vec::new();
        let total = jobs.len();
        for (n, (id, prepared)) in jobs.into_iter().enumerate() {
            match prepared {
                Err(_) => {
                    // Already counted as skip: no key/RAW, or duplicate key with no RAW.
                }
                Ok((bytes, path, _)) => {
                    self.status_message =
                        Some(format!("Pushing to Flipper… {}/{} (#{id:02})", n + 1, total));
                    match self.write_push_to_flipper(&path, &bytes) {
                        Ok(()) => ok += 1,
                        Err(e) => failed.push(format!("#{id:02}: {e}")),
                    }
                }
            }
        }
        let skipped = skip;
        if ok == 0 && failed.is_empty() {
            self.last_error = Some(format!(
                "Nothing to push: {skipped} visible capture(s) have no Flipper key/RAW"
            ));
            return;
        }
        let mut msg = format!("Pushed {ok} of {total} to Flipper (/ext/subghz)");
        if local_notes > 0 {
            msg.push_str(&format!(" · synced {local_notes} local key file(s)"));
        }
        match self.push_hitag2_keys_file_to_flipper() {
            Ok(Some(_)) => msg.push_str(" · hitag2_keys.txt → assets (full)"),
            Ok(None) => {}
            Err(e) => {
                msg.push_str(" · hitag2_keys.txt not updated on Flipper");
                failed.push(e);
            }
        }
        if skipped > 0 {
            msg.push_str(&format!(" · {skipped} skipped (no key/RAW or duplicate key)"));
        }
        if failed.is_empty() {
            self.status_message = Some(msg);
        } else {
            let ids: Vec<&str> = failed.iter().map(|s| s.split(':').next().unwrap_or(s.as_str())).collect();
            msg.push_str(&format!(" · {} failed ({})", failed.len(), ids.join(", ")));
            self.last_error = Some(msg);
            if let Some(first) = failed.first() {
                tracing::warn!("Push all to Flipper: {first}");
            }
        }
    }

    /// Start a Flipper key file export: ask for the file name (default: the RAW export's with
    /// `_key`, so a capture's two exports do not share a name).
    pub fn export_flipper_key(&mut self, id: u32) -> Result<()> {
        let Some(capture) = self.captures.iter().find(|c| c.id == id) else {
            self.last_error = Some(format!("Capture #{:02} not found", id));
            return Ok(());
        };
        if !self.can_export_flipper_key(capture) {
            self.last_error = Some(format!("{} captures cannot be saved as a Flipper key file", capture.protocol_name()));
            return Ok(());
        }
        self.export_filename = format!("{}_key", Self::default_export_filename(capture));
        self.export_capture_id = Some(id);
        self.export_format = Some(ExportFormat::FlipperKey);
        self.input_mode = InputMode::ExportFilename;
        Ok(())
    }

    /// Write the Flipper key file (called after the file name is confirmed). Never over an
    /// existing file; a failure is reported in the status line (app/files.rs).
    pub fn complete_flipper_key_export(&mut self) -> Result<()> {
        let Some(id) = self.export_capture_id else {
            self.last_error = Some("No capture selected for export".to_string());
            return Ok(());
        };
        let Some(capture) = self.captures.iter().find(|c| c.id == id).cloned() else {
            self.last_error = Some(format!("Capture #{:02} not found", id));
            return Ok(());
        };
        self.export_capture_id = None;
        self.export_format = None;
        match self.export_path(&self.export_filename, "sub") {
            Ok(path) => {
                let result = flipper::export_flipper_key(&capture, &self.protocols, &path);
                self.report_export(&path, result);
            }
            Err(e) => self.last_error = Some(e),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::StoredLevelDuration;

    #[test]
    fn show_key_decoded_is_for_decoded_captures_only() {
        let mut c = Capture::from_pairs(1, 433_920_000, Vec::new());
        assert!(!show_key_decoded(&c));
        c.protocol = Some("Acme".into());
        c.status = CaptureStatus::Decoded;
        assert!(show_key_decoded(&c));
        c.status = CaptureStatus::EncoderCapable;
        assert!(show_key_decoded(&c));
        assert!(!delete_key_offered(&c), "no saved HiTag2/BF key");
        assert!(capture_crypto_key_status_text(&c).is_none(), "no crypto key without keystore hit");
    }

    /// A Fiat V1 remote whose key is known (shown in the UI) must land in `hitag2_keys.txt` without
    /// waiting for Push — same path RX / import / session restore use via `auto_bf_listed`.
    #[test]
    fn auto_export_sub_writes_protocol_serial_under_exports_auto() {
        let dir = std::env::temp_dir().join(format!("kat_auto_sub_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let reg = ProtocolRegistry::new();
        let text = "Filetype: Flipper SubGhz Key File\nVersion: 1\nFrequency: 433920000\n\
                    Preset: FuriHalSubGhzPreset2FSKDev476Async\nProtocol: Kia V0\nBit: 61\n\
                    Key: 0F 73 91 67 BD 75 B2 BD\n";
        let key = crate::protocols::FlipperKey::parse(text).unwrap();
        let c = flipper::capture_from_key(&key, &reg, 7).unwrap();
        let note = auto_export_sub_locally(&c, &reg, &dir);
        assert!(note.as_ref().is_some_and(|n| n.contains("key →")), "{note:?}");
        let auto = dir.join(AUTO_SUB_DIR);
        let entries: Vec<_> = std::fs::read_dir(&auto).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].ends_with("_key.sub"), "{entries:?}");
        assert!(entries[0].contains("Kia_V0_"), "{entries:?}");
        // Overwrite same remote.
        let again = auto_export_sub_locally(&c, &reg, &dir);
        assert!(again.is_some());
        assert_eq!(std::fs::read_dir(&auto).unwrap().count(), 1);
        let unknown = Capture::from_pairs(9, 433_920_000, Vec::new());
        assert!(auto_export_sub_locally(&unknown, &reg, &dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_crypto_keys_writes_hitag2_keystore_from_shown_key() {
        use crate::protocols::hitag2_hell as hell;
        let dir = std::env::temp_dir().join(format!("kat_hitag2_persist_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // UID unused elsewhere: hitag2_keys DB is process-global.
        let uid = 0x0A3B_FA2Bu32;
        let key_std: u64 = 0xC05F_BEF2_92F7; // Standard; Hell/Fiat file order = BEF292F7C05F
        let fiat = [0xBE, 0xF2, 0x92, 0xF7, 0xC0, 0x5F];
        let (btn, ctrl) = (0x4u8, 0x101u16);
        let hop = hell::authenticator(key_std, uid, u32::from(ctrl), btn);
        let mut raw = [0u8; 13];
        raw[1] = 0x01;
        raw[2..6].copy_from_slice(&uid.to_be_bytes());
        raw[6] = (btn << 4) | (ctrl >> 6) as u8;
        raw[7] = (((ctrl & 0x3F) << 2) as u8) | (hop >> 30) as u8;
        raw[8] = (hop >> 22) as u8;
        raw[9] = (hop >> 14) as u8;
        raw[10] = (hop >> 6) as u8;
        raw[11] = ((hop << 2) as u8) | 0x02;
        raw[12] = raw[..12].iter().fold(0x01, |a, b| a ^ b);
        hitag2_keys::tests::remember_for_test(uid, fiat);
        let mut c = Capture::from_pairs(1, 433_920_000, Vec::new());
        c.protocol = Some("Fiat V1".into());
        c.status = CaptureStatus::EncoderCapable;
        (c.serial, c.button, c.counter, c.crc_valid) = (Some(uid), Some(btn), Some(ctrl), true);
        c.data = u64::from_be_bytes(raw[..8].try_into().unwrap());
        c.data_count_bit = 104;
        c.data_extra = Some(raw[8..].iter().fold(0u64, |a, &b| (a << 8) | u64::from(b)));
        assert!(hitag2_keys::shown_key("Fiat V1", &c.decoded_signal()).is_some());
        let note = persist_crypto_keys_locally(&c, &dir);
        assert!(note.as_ref().is_some_and(|n| n.contains("HiTag2")), "{note:?}");
        let text = std::fs::read_to_string(dir.join(hitag2_keys::FILE_NAME)).unwrap();
        assert!(text.contains(&format!("{uid:08X}")), "{text}");
        assert!(text.contains("BEF292F7C05F"), "Fiat/cipher order in file:\n{text}");
        assert!(persist_crypto_keys_locally(&c, &dir).is_some());
        let text2 = std::fs::read_to_string(dir.join(hitag2_keys::FILE_NAME)).unwrap();
        assert_eq!(
            text2.lines().filter(|l| l.starts_with(&format!("{uid:08X}"))).count(),
            1,
            "{text2}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_crypto_keys_writes_keeloq_user_keystore() {
        let dir = std::env::temp_dir().join(format!("kat_push_persist_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = Capture::from_pairs(1, 433_920_000, Vec::new());
        c.status = CaptureStatus::Decoded;
        let name = "BF_00D0921";
        crate::protocols::keeloq_common::add_keeloq_key(crate::protocols::keeloq_common::MfKey {
            name: name.into(),
            learning: 8,
            key: 0xABCD_EF12_3400_0000,
        });
        c.serial = Some(0x00D0_921);
        let note = persist_crypto_keys_locally(&c, &dir);
        assert!(note.as_ref().is_some_and(|n| n.contains(name)), "{note:?}");
        let text = std::fs::read_to_string(dir.join("keeloq_mfcodes_user")).unwrap();
        assert!(text.contains(name), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flipper_hitag2_keys_asset_path() {
        assert_eq!(
            FLIPPER_HITAG2_KEYS,
            "/ext/subghz/assets/hitag2_keys.txt",
            "Flipper-ARF / doctor-firmware SubGhz assets path"
        );
        assert!(FLIPPER_HITAG2_KEYS.starts_with(&format!("{SUBGHZ_DIR}/assets/")));
    }

    /// Push assets mirror reads the whole local file (no N-line / size cap before upload).
    #[test]
    fn hitag2_keys_mirror_bytes_are_uncapped() {
        let dir = std::env::temp_dir().join(format!("kat_hitag2_mirror_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(hitag2_keys::FILE_NAME);
        let mut body = String::from("# Flipper Hitag2 UID keys\n# UID KEY EPOCH SEED\n");
        for i in 0..40u32 {
            body.push_str(&format!("{i:08X} AABBCCDDEEFF 0 -\n"));
        }
        std::fs::write(&path, &body).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), body.len(), "mirror must send every byte");
        assert_eq!(
            String::from_utf8_lossy(&bytes).lines().filter(|l| !l.starts_with('#') && !l.is_empty()).count(),
            40
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn push_payload_key_path_is_stable_per_remote() {
        let reg = ProtocolRegistry::new();
        let text = "Filetype: Flipper SubGhz Key File\nVersion: 1\nFrequency: 433920000\n\
                    Preset: FuriHalSubGhzPreset2FSKDev476Async\nProtocol: Kia V0\nBit: 61\n\
                    Key: 0F 73 91 67 BD 75 B2 BD\n";
        let key = crate::protocols::FlipperKey::parse(text).unwrap();
        let c = flipper::capture_from_key(&key, &reg, 7).unwrap();
        let (_, path, kind) = flipper_push_payload(&c, &reg, true).unwrap();
        assert_eq!(kind, "key");
        assert!(path.starts_with("/ext/subghz/"), "{path}");
        assert!(path.ends_with("_key.sub"), "{path}");
        assert!(!path.contains(' '), "no spaces in Flipper path: {path}");
        // Protocol_SERIAL_key.sub — not Year_Make_… or capture-id based.
        assert!(path.contains("Kia_V0_"), "expected protocol in {path}");
        if let Some(s) = c.serial {
            assert!(path.contains(&format!("{s:08X}")), "expected serial in {path}");
        }
        let mut again = c.clone();
        again.id = 99;
        let (_, path2, _) = flipper_push_payload(&again, &reg, true).unwrap();
        assert_eq!(path, path2, "re-push must overwrite the same .sub");
        let empty = Capture::from_pairs(3, 433_920_000, Vec::new());
        assert!(flipper_push_payload(&empty, &reg, true).is_err());
    }

    #[test]
    fn push_payload_dedupes_key_file_to_raw_when_disallowed() {
        let reg = ProtocolRegistry::new();
        let text = "Filetype: Flipper SubGhz Key File\nVersion: 1\nFrequency: 433920000\n\
                    Preset: FuriHalSubGhzPreset2FSKDev476Async\nProtocol: Kia V0\nBit: 61\n\
                    Key: 0F 73 91 67 BD 75 B2 BD\n";
        let key = crate::protocols::FlipperKey::parse(text).unwrap();
        let c = flipper::capture_from_key(&key, &reg, 7).unwrap();
        // Key-only capture: without allow_key_file there is nothing to push.
        assert!(flipper_push_payload(&c, &reg, false).is_err());
    }

    /// Captures without raw pairs lose Replay, the RAW export and Analyze; the key-file
    /// export sits after the RAW export (or the .fob export when the RAW one is gone).
    #[test]
    fn signal_menu_fits_the_capture() {
        use SignalAction::*;
        let car = SignalAction::ALL.to_vec();
        let mut a = car.clone();
        fit_signal_actions(&mut a, true, false, false);
        assert_eq!(a, car);
        let mut a = car.clone();
        fit_signal_actions(&mut a, true, true, false);
        assert_eq!(a, [Replay, Lock, Unlock, Trunk, Panic, ExportFob, ExportFlipper, ExportFlipperKey, Analyze, Delete]);
        let mut a = car.clone();
        fit_signal_actions(&mut a, false, true, false);
        assert_eq!(a, [Lock, Unlock, Trunk, Panic, ExportFob, ExportFlipperKey, Delete]);
        let gate = vec![Replay, SendNextCode, ExportFob, ExportFlipper, Analyze, Delete];
        let mut a = gate.clone();
        fit_signal_actions(&mut a, false, true, false);
        assert_eq!(a, [SendNextCode, ExportFob, ExportFlipperKey, Delete]);
        let mut a = vec![ExportFob, ExportFlipper, Analyze, Delete];
        fit_signal_actions(&mut a, false, false, false);
        assert_eq!(a, [ExportFob, Delete]);
        let mut a = car.clone();
        fit_signal_actions(&mut a, true, true, true);
        assert_eq!(
            a,
            [
                Replay, Lock, Unlock, Trunk, Panic, ExportFob, ExportFlipper, ExportFlipperKey, PushToFlipper,
                Analyze, Delete
            ]
        );
        // Bulk push is offered whenever a Flipper is present, even if this frame has no key/RAW.
        let mut a = car.clone();
        fit_signal_actions(&mut a, false, false, true);
        assert!(a.contains(&PushToFlipper), "{a:?}");
        assert!(!a.contains(&Replay));
        assert!(!a.contains(&ExportFlipper));
    }

    /// The default export name never contains a path separator (makes such as "Kia/Hyundai").
    #[test]
    fn default_export_name_is_a_plain_file_name() {
        let mut c = Capture::from_pairs(1, 433_920_000, Vec::new());
        c.protocol = Some("Kia V0".into());
        c.button = Some(2);
        let name = App::default_export_filename(&c);
        assert_eq!(name, "Unknown_Kia-Hyundai_Unknown_Unknown_Unlock");
        c.make = Some("Honda/Acura".into());
        assert!(!App::default_export_filename(&c).contains('/'));
        // What the export form builds from its fields is the same name: an empty field is Unknown.
        assert_eq!(App::export_stem("", "Kia/Hyundai", " ", "", "Unlock"), name);
        assert_eq!(App::export_stem("2015", "Kia", "Sportage SX", "NA", "-"), "2015_Kia_Sportage_SX_NA_Unknown");
        // An unknown capture has nothing to name it by.
        let unknown = Capture::from_pairs(2, 433_920_000, Vec::new());
        assert_eq!(App::default_export_filename(&unknown), "Unknown_Unknown_Unknown_Unknown_Unknown");
    }

    /// A key-file capture saved as `.fob` (no raw pairs) imports EncoderCapable again: its encoder
    /// works from the stored fields. A capture whose encoder cannot transmit does not.
    #[test]
    fn fob_without_pairs_keeps_tx_when_the_encoder_works() {
        let reg = ProtocolRegistry::new();
        let text = "Filetype: Flipper SubGhz Key File\nVersion: 1\nFrequency: 433920000\n\
                    Preset: FuriHalSubGhzPreset2FSKDev476Async\nProtocol: Kia V0\nBit: 61\n\
                    Key: 0F 73 91 67 BD 75 B2 BD\n";
        let key = crate::protocols::FlipperKey::parse(text).unwrap();
        let c = flipper::capture_from_key(&key, &reg, 1).unwrap();
        let path = std::env::temp_dir().join(format!("kat_key_fob_{}.fob", std::process::id()));
        crate::export::fob::export_fob(&c, &path, true, None).unwrap();
        let imported = crate::export::fob::import_fob(&path, 2);
        let _ = std::fs::remove_file(&path);
        let imported = imported.unwrap();
        assert!(imported.raw_pairs.is_empty());
        assert_eq!(imported.status, CaptureStatus::EncoderCapable);
        assert!(encoder_works(&reg, &imported));
        assert_eq!(imported.decoded_signal(), c.decoded_signal());
        assert_eq!(imported.rf_preset, c.rf_preset);

        let mut unknown = Capture::from_pairs(3, 433_920_000, vec![StoredLevelDuration { level: true, duration_us: 1 }]);
        unknown.protocol = Some("No Such Protocol".into());
        assert!(!encoder_works(&reg, &unknown));
    }
}
