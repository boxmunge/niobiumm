//! The document around a page's body: title, mark, favicon and stylesheet.
use super::css::brand_css;
use super::ctx::PageCtx;
use super::msg::Msg;
use super::tpl::{render_template, template, Fragment, Slot, Template};
use nbm_types::{Brand, ErrorCode, NbmError};

const MARK_LOGO: Template = template!("mark_logo");
const MARK_NAME: Template = template!("mark_name");
const FAVICON: Template = template!("favicon");

pub(super) struct Chrome {
    pub title: String,
    pub mark: Fragment,
    pub favicon: Fragment,
    pub css: Fragment,
}

fn empty() -> Fragment {
    Fragment::trusted(String::new())
}

/// The value of a brand text slot, with its language tag. `Brand::from_value` allows one
/// language at most, but a `Brand` can also be built by deserialisation, so a second one is
/// refused here rather than silently ignored.
pub(super) fn brand_text<'a>(
    brand: &'a Brand,
    get: fn(&'a nbm_types::TextSlots) -> Option<&'a String>,
) -> Result<Option<(&'a str, &'a str)>, NbmError> {
    if brand.text.len() > 1 {
        return Err(internal(format!(
            "the brand has {} text languages; pages take one",
            brand.text.len()
        )));
    }
    Ok(brand
        .text
        .iter()
        .next()
        .and_then(|(lang, slots)| get(slots).map(|t| (lang.as_str(), t.as_str()))))
}

pub(super) fn chrome(ctx: &PageCtx, page_name: &str) -> Result<Chrome, NbmError> {
    let Some(cfg) = ctx.config() else {
        return Ok(Chrome {
            title: page_name.to_owned(),
            mark: empty(),
            favicon: empty(),
            css: brand_css(&Brand::default()),
        });
    };
    let brand = &cfg.realm.brand;
    let display = cfg.realm.display_name.as_str();
    let site = brand_text(brand, |s| s.tab_title.as_ref())?.map_or(display, |(_, t)| t);
    let title = Msg::PageTitle.fill(&[("page", page_name), ("site", site)])?;
    let mark = match brand
        .logo
        .as_ref()
        .and_then(|l| ctx.image_url(&l.sha256).map(|u| (l, u)))
    {
        Some((logo, src)) => render_template(
            &MARK_LOGO,
            &[
                ("src", Slot::Text(src)),
                (
                    "alt",
                    Slot::Text(logo.alt.clone().unwrap_or_else(|| display.to_owned())),
                ),
            ],
        )?,
        None => render_template(&MARK_NAME, &[("name", Slot::Text(display.to_owned()))])?,
    };
    let favicon = match brand
        .favicon
        .as_ref()
        .and_then(|f| ctx.image_url(&f.sha256))
    {
        Some(href) => render_template(&FAVICON, &[("href", Slot::Text(href))])?,
        None => empty(),
    };
    Ok(Chrome {
        title,
        mark,
        favicon,
        css: brand_css(brand),
    })
}

/// Whether the page carries brand images that must load from the auth host.
pub(super) fn has_images(brand: &Brand) -> bool {
    brand.logo.is_some() || brand.favicon.is_some()
}

pub(super) fn internal(message: String) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        message,
        "fix the page or the context it was given",
    )
}
