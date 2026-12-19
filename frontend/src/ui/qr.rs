//! QR codes rendered locally as SVG (the TOTP `otpauth://` URI must never go to a third-party
//! service, contract § `POST /me/totp/enrol`).

use nsh_core::element::ImageSrc;
use nsh_core::prelude::*;
use qrcode::QrCode;
use qrcode::render::svg;

/// SVG markup of a QR code for `data`, at least `size` points wide; `None` if the data does not
/// fit in a QR code.
pub fn qr_svg(data: &str, size: u32) -> Option<String> {
    let code = QrCode::new(data.as_bytes()).ok()?;
    Some(
        code.render::<svg::Color<'_>>()
            .min_dimensions(size, size)
            .dark_color(svg::Color("#000000"))
            .light_color(svg::Color("#ffffff"))
            .quiet_zone(true)
            .build(),
    )
}

/// The QR code as an element (nothing when `data` cannot be encoded).
pub fn qr_code(data: &str, size: u32) -> AnyElement {
    match qr_svg(data, size) {
        Some(markup) => svg(ImageSrc::svg_markup(&markup))
            .w(px(size as f32))
            .h(px(size as f32))
            .label(|| SharedString::from(t!("ui.qr_label")))
            .into_element(),
        None => view().into_element(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_otpauth_uri() {
        let svg = qr_svg(
            "otpauth://totp/Code%20Security%20Scan:admin?secret=JBSWY3DPEHPK3PXP&issuer=Code%20Security%20Scan",
            200,
        )
        .unwrap();
        assert!(svg.starts_with("<?xml") || svg.starts_with("<svg"));
        assert!(svg.contains("<svg"));
    }
}
