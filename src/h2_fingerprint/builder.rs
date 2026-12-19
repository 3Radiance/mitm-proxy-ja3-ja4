//! Upstream HTTP/2 client builder, ported from cray
//! (`layers/src/fingerprint/http2/builder.rs`). cray loads the profile from a
//! TOML file by path; here the config is already parsed from YAML, so the
//! builder takes `&Http2Config` directly.

use crate::config::Http2Config;
use anyhow::Result;
use http2::frame::{Priorities, PseudoOrder, SettingsOrder};

pub fn http2_builder(config: &Http2Config) -> Result<http2::client::Builder> {
    let mut builder = http2::client::Builder::new();

    config.validate()?;

    let mut pseudo_builder = PseudoOrder::builder();
    let pseudo_headers_order = config.parse_pseudo_headers()?;
    for id in pseudo_headers_order {
        pseudo_builder = pseudo_builder.push(id);
    }
    builder.headers_pseudo_order(pseudo_builder.build());

    let mut settings_builder = SettingsOrder::builder();
    let settings_order = config.parse_settings_order()?;
    for id in settings_order {
        settings_builder = settings_builder.push(id);
    }
    builder.settings_order(settings_builder.build());

    set_settings_frame(&mut builder, config)?;

    if let Some(frames) = &config.priority_frames {
        if !frames.is_empty() {
            let mut priorities_builder = Priorities::builder();
            for frame in config.parse_priority_frames() {
                priorities_builder = priorities_builder.push(frame);
            }
            builder.priorities(priorities_builder.build());
        }
    }

    if let Some(dependency) = config.parse_headers_priority() {
        builder.headers_stream_dependency(dependency);
    }

    if let Some(cwu) = config.connection_window_update {
        // The profile field is the WINDOW_UPDATE increment itself, while
        // `initial_connection_window_size` is the absolute connection window
        // (default 65535): the crate emits `value - 65535` on the wire.
        // Adding the default back makes the wire increment match the profile.
        builder.initial_connection_window_size(cwu.saturating_add(65535));
    }

    let initial_id = if let Some(explicit) = config.initial_stream_id {
        explicit
    } else {
        match &config.priority_frames {
            Some(frames) if !frames.is_empty() => {
                frames.iter().map(|f| f.stream_id).max().unwrap_or(0) + 2
            }
            _ => 1,
        }
    };
    builder.initial_stream_id(initial_id);

    Ok(builder)
}

pub fn set_settings_frame(
    builder: &mut http2::client::Builder,
    config: &Http2Config,
) -> Result<()> {
    // Only settings named in `settings_order` are applied. The http2 crate
    // emits every value set on the builder (appending out-of-order ones at
    // the end), so values present in `[settings]` but absent from the order
    // list must not be set here at all — generated profiles rely on that for
    // placeholder values such as a formal `enable_push = true`.
    let order: Option<std::collections::HashSet<String>> = config
        .settings_order
        .as_ref()
        .map(|o| o.iter().map(|s| s.to_ascii_lowercase()).collect());
    let has = |name: &str| order.as_ref().is_none_or(|set| set.contains(name));

    if let Some(settings) = &config.settings {
        if has("header_table_size") {
            if let Some(v) = settings.header_table_size {
                builder.header_table_size(v);
            }
        }

        if has("initial_window_size") {
            if let Some(v) = settings.initial_window_size {
                builder.initial_window_size(v);
            }
        }

        if has("max_frame_size") {
            if let Some(v) = settings.max_frame_size {
                builder.max_frame_size(v);
            }
        }

        if has("max_concurrent_streams") {
            if let Some(v) = settings.max_concurrent_streams {
                builder.max_concurrent_streams(v);
            }
        }

        if has("enable_push") {
            if let Some(v) = settings.enable_push {
                builder.enable_push(v);
            }
        }

        if has("max_header_list_size") {
            if let Some(v) = settings.max_header_list_size {
                builder.max_header_list_size(v);
            }
        }

        if has("enable_connect_protocol") {
            if let Some(v) = settings.enable_connect_protocol {
                builder.enable_connect_protocol(v);
            }
        }

        if has("no_rfc7540_priorities") {
            if let Some(v) = settings.no_rfc7540_priorities {
                builder.no_rfc7540_priorities(v);
            }
        }
    }
    Ok(())
}
