//! Apple storefront region tables and helpers.
//!
//! Ported faithfully from the reference Go `account/storefront.go` tables and
//! helpers, plus the `DefaultStorefront` constant from `account/profile.go`.
//! All data is `'static`; no I/O or global state is involved.

/// Default storefront header value used when none is configured or recorded
/// (matches `account.DefaultStorefront`).
pub const DEFAULT_STOREFRONT: &str = "143441-1,29";

/// Bare numeric US storefront ID used by Store clients as a fallback when a
/// storefront header is absent.
pub const DEFAULT_STOREFRONT_ID: &str = "143441";

/// Region code of the default US storefront.
pub const DEFAULT_REGION: &str = "us";

/// Locale of the default US storefront.
pub const DEFAULT_LOCALE: &str = "en_US";

/// IANA time zone of the default US storefront.
pub const DEFAULT_TIME_ZONE: &str = "America/New_York";

/// Locale and IANA time-zone metadata for a storefront region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionInfo {
    pub locale: &'static str,
    pub time_zone: &'static str,
}

/// Apple numeric storefront IDs mapped to lowercase ISO 3166-1 alpha-2
/// region codes (Go `storefrontRegions`, kept in ascending ID order).
pub const STOREFRONT_REGIONS: &'static [(&'static str, &'static str)] = &[
    ("143441", "us"),
    ("143442", "fr"),
    ("143443", "de"),
    ("143444", "gb"),
    ("143445", "at"),
    ("143446", "be"),
    ("143447", "fi"),
    ("143448", "gr"),
    ("143449", "ie"),
    ("143450", "it"),
    ("143451", "lu"),
    ("143452", "nl"),
    ("143453", "pt"),
    ("143454", "es"),
    ("143455", "ca"),
    ("143456", "se"),
    ("143457", "no"),
    ("143458", "dk"),
    ("143459", "ch"),
    ("143460", "au"),
    ("143461", "nz"),
    ("143462", "jp"),
    ("143463", "hk"),
    ("143464", "sg"),
    ("143465", "cn"),
    ("143466", "kr"),
    ("143467", "in"),
    ("143468", "mx"),
    ("143469", "ru"),
    ("143470", "tw"),
    ("143471", "vn"),
    ("143472", "za"),
    ("143473", "my"),
    ("143474", "ph"),
    ("143475", "th"),
    ("143476", "id"),
    ("143478", "pl"),
    ("143479", "sa"),
    ("143480", "tr"),
    ("143481", "ae"),
    ("143482", "hu"),
    ("143483", "cl"),
    ("143489", "cz"),
    ("143491", "il"),
    ("143492", "ua"),
    ("143501", "co"),
    ("143503", "br"),
    ("143505", "ar"),
    ("143507", "pe"),
    ("143515", "mo"),
    ("143516", "eg"),
    ("143561", "ng"),
];

/// Region code to locale and IANA time-zone metadata
/// (Go `storefrontRegionMap`).
pub const REGION_INFO: &'static [(&'static str, RegionInfo)] = &[
    (
        "us",
        RegionInfo {
            locale: "en_US",
            time_zone: "America/New_York",
        },
    ),
    (
        "gb",
        RegionInfo {
            locale: "en_GB",
            time_zone: "Europe/London",
        },
    ),
    (
        "cn",
        RegionInfo {
            locale: "zh_CN",
            time_zone: "Asia/Shanghai",
        },
    ),
    (
        "jp",
        RegionInfo {
            locale: "ja_JP",
            time_zone: "Asia/Tokyo",
        },
    ),
    (
        "hk",
        RegionInfo {
            locale: "zh_HK",
            time_zone: "Asia/Hong_Kong",
        },
    ),
    (
        "mo",
        RegionInfo {
            locale: "zh_MO",
            time_zone: "Asia/Macau",
        },
    ),
    (
        "tw",
        RegionInfo {
            locale: "zh_TW",
            time_zone: "Asia/Taipei",
        },
    ),
    (
        "kr",
        RegionInfo {
            locale: "ko_KR",
            time_zone: "Asia/Seoul",
        },
    ),
    (
        "de",
        RegionInfo {
            locale: "de_DE",
            time_zone: "Europe/Berlin",
        },
    ),
    (
        "fr",
        RegionInfo {
            locale: "fr_FR",
            time_zone: "Europe/Paris",
        },
    ),
    (
        "au",
        RegionInfo {
            locale: "en_AU",
            time_zone: "Australia/Sydney",
        },
    ),
    (
        "ca",
        RegionInfo {
            locale: "en_CA",
            time_zone: "America/Toronto",
        },
    ),
    (
        "it",
        RegionInfo {
            locale: "it_IT",
            time_zone: "Europe/Rome",
        },
    ),
    (
        "es",
        RegionInfo {
            locale: "es_ES",
            time_zone: "Europe/Madrid",
        },
    ),
    (
        "nl",
        RegionInfo {
            locale: "nl_NL",
            time_zone: "Europe/Amsterdam",
        },
    ),
    (
        "br",
        RegionInfo {
            locale: "pt_BR",
            time_zone: "America/Sao_Paulo",
        },
    ),
    (
        "mx",
        RegionInfo {
            locale: "es_MX",
            time_zone: "America/Mexico_City",
        },
    ),
    (
        "in",
        RegionInfo {
            locale: "en_IN",
            time_zone: "Asia/Kolkata",
        },
    ),
    (
        "sg",
        RegionInfo {
            locale: "en_SG",
            time_zone: "Asia/Singapore",
        },
    ),
    (
        "nz",
        RegionInfo {
            locale: "en_NZ",
            time_zone: "Pacific/Auckland",
        },
    ),
    (
        "se",
        RegionInfo {
            locale: "sv_SE",
            time_zone: "Europe/Stockholm",
        },
    ),
    (
        "no",
        RegionInfo {
            locale: "nb_NO",
            time_zone: "Europe/Oslo",
        },
    ),
    (
        "dk",
        RegionInfo {
            locale: "da_DK",
            time_zone: "Europe/Copenhagen",
        },
    ),
    (
        "fi",
        RegionInfo {
            locale: "fi_FI",
            time_zone: "Europe/Helsinki",
        },
    ),
    (
        "at",
        RegionInfo {
            locale: "de_AT",
            time_zone: "Europe/Vienna",
        },
    ),
    (
        "ch",
        RegionInfo {
            locale: "de_CH",
            time_zone: "Europe/Zurich",
        },
    ),
    (
        "be",
        RegionInfo {
            locale: "nl_BE",
            time_zone: "Europe/Brussels",
        },
    ),
    (
        "ie",
        RegionInfo {
            locale: "en_IE",
            time_zone: "Europe/Dublin",
        },
    ),
    (
        "pt",
        RegionInfo {
            locale: "pt_PT",
            time_zone: "Europe/Lisbon",
        },
    ),
    (
        "gr",
        RegionInfo {
            locale: "el_GR",
            time_zone: "Europe/Athens",
        },
    ),
    (
        "lu",
        RegionInfo {
            locale: "fr_LU",
            time_zone: "Europe/Luxembourg",
        },
    ),
    (
        "tr",
        RegionInfo {
            locale: "tr_TR",
            time_zone: "Europe/Istanbul",
        },
    ),
    (
        "ru",
        RegionInfo {
            locale: "ru_RU",
            time_zone: "Europe/Moscow",
        },
    ),
    (
        "vn",
        RegionInfo {
            locale: "vi_VN",
            time_zone: "Asia/Ho_Chi_Minh",
        },
    ),
    (
        "za",
        RegionInfo {
            locale: "en_ZA",
            time_zone: "Africa/Johannesburg",
        },
    ),
    (
        "my",
        RegionInfo {
            locale: "ms_MY",
            time_zone: "Asia/Kuala_Lumpur",
        },
    ),
    (
        "ph",
        RegionInfo {
            locale: "en_PH",
            time_zone: "Asia/Manila",
        },
    ),
    (
        "th",
        RegionInfo {
            locale: "th_TH",
            time_zone: "Asia/Bangkok",
        },
    ),
    (
        "id",
        RegionInfo {
            locale: "id_ID",
            time_zone: "Asia/Jakarta",
        },
    ),
    (
        "pl",
        RegionInfo {
            locale: "pl_PL",
            time_zone: "Europe/Warsaw",
        },
    ),
    (
        "sa",
        RegionInfo {
            locale: "ar_SA",
            time_zone: "Asia/Riyadh",
        },
    ),
    (
        "ae",
        RegionInfo {
            locale: "ar_AE",
            time_zone: "Asia/Dubai",
        },
    ),
    (
        "hu",
        RegionInfo {
            locale: "hu_HU",
            time_zone: "Europe/Budapest",
        },
    ),
    (
        "cl",
        RegionInfo {
            locale: "es_CL",
            time_zone: "America/Santiago",
        },
    ),
    (
        "cz",
        RegionInfo {
            locale: "cs_CZ",
            time_zone: "Europe/Prague",
        },
    ),
    (
        "il",
        RegionInfo {
            locale: "he_IL",
            time_zone: "Asia/Jerusalem",
        },
    ),
    (
        "ua",
        RegionInfo {
            locale: "uk_UA",
            time_zone: "Europe/Kyiv",
        },
    ),
    (
        "co",
        RegionInfo {
            locale: "es_CO",
            time_zone: "America/Bogota",
        },
    ),
    (
        "ar",
        RegionInfo {
            locale: "es_AR",
            time_zone: "America/Argentina/Buenos_Aires",
        },
    ),
    (
        "pe",
        RegionInfo {
            locale: "es_PE",
            time_zone: "America/Lima",
        },
    ),
    (
        "eg",
        RegionInfo {
            locale: "ar_EG",
            time_zone: "Africa/Cairo",
        },
    ),
    (
        "ng",
        RegionInfo {
            locale: "en_NG",
            time_zone: "Africa/Lagos",
        },
    ),
];

/// Returns the numeric storefront ID to region code table.
pub fn storefront_regions() -> &'static [(&'static str, &'static str)] {
    STOREFRONT_REGIONS
}

/// Returns the region code to locale/time-zone metadata table.
pub fn region_infos() -> &'static [(&'static str, RegionInfo)] {
    REGION_INFO
}

/// Looks up metadata for a two-letter region code (trimmed, case-insensitive).
pub fn region_info(region: &str) -> Option<RegionInfo> {
    let code = region.trim();
    if code.is_empty() {
        return None;
    }
    let lowered = code.to_ascii_lowercase();
    REGION_INFO
        .iter()
        .find(|(key, _)| *key == lowered.as_str())
        .map(|(_, info)| *info)
}

/// Returns the metadata for a region, falling back to the US defaults.
pub fn region_info_or_default(region: &str) -> RegionInfo {
    region_info(region).unwrap_or(RegionInfo {
        locale: DEFAULT_LOCALE,
        time_zone: DEFAULT_TIME_ZONE,
    })
}

/// Derives a lowercase two-letter region code from a storefront header such
/// as `"143441-1,29"` or `"143462"` (Go `RegionFromStorefront`).
///
/// Mirrors the reference behaviour exactly:
/// - an already two-letter ASCII region is lowercased and returned as-is;
/// - otherwise the numeric prefix before `-` and `,` is trimmed and looked up
///   in [`STOREFRONT_REGIONS`];
/// - an unknown two-letter ASCII prefix is lowercased and returned;
/// - everything else returns an empty string.
pub fn region_from_storefront(storefront: &str) -> String {
    let trimmed = storefront.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.len() == 2 && trimmed.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return trimmed.to_ascii_lowercase();
    }
    let mut numeric = match trimmed.find('-') {
        Some(index) => &trimmed[..index],
        None => trimmed,
    };
    if let Some(index) = numeric.find(',') {
        numeric = &numeric[..index];
    }
    let numeric = numeric.trim();
    if let Some((_, region)) = STOREFRONT_REGIONS.iter().find(|(id, _)| *id == numeric) {
        return (*region).to_owned();
    }
    if numeric.len() == 2 && numeric.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return numeric.to_ascii_lowercase();
    }
    String::new()
}

/// Returns the `(locale, IANA time zone)` pair matching a storefront string,
/// falling back to `("en_US", "America/New_York")` (Go `StorefrontRegion`).
pub fn storefront_region(storefront: &str) -> (&'static str, &'static str) {
    let country = region_from_storefront(storefront);
    if let Some((_, info)) = REGION_INFO.iter().find(|(key, _)| *key == country.as_str()) {
        return (info.locale, info.time_zone);
    }
    (DEFAULT_LOCALE, DEFAULT_TIME_ZONE)
}

/// Returns the locale matching a storefront header, e.g. `"ja_JP"`.
pub fn storefront_locale(storefront: &str) -> &'static str {
    storefront_region(storefront).0
}

/// Returns the IANA time zone matching a storefront header, e.g. `"Asia/Tokyo"`.
pub fn storefront_time_zone(storefront: &str) -> &'static str {
    storefront_region(storefront).1
}

/// Alias for [`storefront_time_zone`].
pub fn storefront_timezone(storefront: &str) -> &'static str {
    storefront_time_zone(storefront)
}

/// Returns the locale as an `Accept-Language` style tag (`"en-US"`,
/// `"ja-JP"`), replacing the plist locale separator `_` with `-`.
pub fn storefront_locale_tag(storefront: &str) -> String {
    storefront_locale(storefront).replace('_', "-")
}

/// Trims a storefront string and substitutes [`DEFAULT_STOREFRONT`] when it is
/// empty, mirroring device/profile parsing in the reference implementation.
pub fn normalize_storefront(storefront: &str) -> String {
    let trimmed = storefront.trim();
    if trimmed.is_empty() {
        DEFAULT_STOREFRONT.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Resolves a two-letter region code (trimmed, case-insensitive) to its
/// numeric storefront ID. Returns `None` for unknown regions.
pub fn storefront_for_region(region: &str) -> Option<&'static str> {
    let code = region.trim();
    if code.is_empty() {
        return None;
    }
    STOREFRONT_REGIONS
        .iter()
        .find(|(_, reg)| (*reg).eq_ignore_ascii_case(code))
        .map(|(id, _)| *id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn tables_are_complete_ordered_and_duplicate_free() {
        assert_eq!(STOREFRONT_REGIONS.len(), 52);
        assert_eq!(REGION_INFO.len(), 52);

        let mut ids = BTreeSet::new();
        let mut regions = BTreeSet::new();
        for &(id, region) in STOREFRONT_REGIONS {
            assert!(id.len() == 6, "unexpected storefront id {id:?}");
            assert!(id.bytes().all(|byte| byte.is_ascii_digit()));
            assert!(ids.insert(id), "duplicate storefront id {id}");
            assert_eq!(region.len(), 2, "unexpected region code {region:?}");
            assert!(region.bytes().all(|byte| byte.is_ascii_lowercase()));
            assert!(regions.insert(region), "duplicate region {region}");
        }

        let mut metadata_regions = BTreeSet::new();
        for &(region, info) in REGION_INFO {
            assert_eq!(region.len(), 2);
            assert!(
                metadata_regions.insert(region),
                "duplicate metadata for {region}"
            );
            assert!(
                info.locale.contains('_'),
                "locale {}/{} missing territory",
                region,
                info.locale
            );
            assert!(!info.time_zone.is_empty());
        }
        assert_eq!(
            regions, metadata_regions,
            "table and metadata regions differ"
        );

        let numbers: Vec<u32> = STOREFRONT_REGIONS
            .iter()
            .map(|(id, _)| id.parse::<u32>().expect("numeric storefront id"))
            .collect();
        assert!(numbers.windows(2).all(|pair| pair[0] < pair[1]));

        assert_eq!(storefront_regions(), STOREFRONT_REGIONS);
        assert_eq!(region_infos(), REGION_INFO);
    }

    #[test]
    fn every_storefront_id_resolves_to_region_and_metadata() {
        for &(id, region) in STOREFRONT_REGIONS {
            assert_eq!(region_from_storefront(id), region);
            assert_eq!(region_from_storefront(&format!("{id}-1,29")), region);
            let (locale, time_zone) = storefront_region(id);
            let info = region_info(region).expect("metadata for region");
            assert_eq!((locale, time_zone), (info.locale, info.time_zone));
        }
    }

    #[test]
    fn region_from_storefront_matches_reference_behaviour() {
        assert_eq!(region_from_storefront("143441"), "us");
        assert_eq!(region_from_storefront("143441-1,29"), "us");
        assert_eq!(region_from_storefront("143441,29"), "us");
        assert_eq!(region_from_storefront(" 143441 -1,29 "), "us");
        assert_eq!(region_from_storefront("143465"), "cn");
        assert_eq!(region_from_storefront("143462-1,31"), "jp");
        assert_eq!(region_from_storefront("143480-2,31"), "tr");
        assert_eq!(region_from_storefront("US"), "us");
        assert_eq!(region_from_storefront(" jp "), "jp");
        assert_eq!(region_from_storefront("Jp-1,2"), "jp");
        assert_eq!(region_from_storefront("zz"), "zz");
        assert_eq!(region_from_storefront(""), "");
        assert_eq!(region_from_storefront("   "), "");
        assert_eq!(region_from_storefront("-1,29"), "");
        assert_eq!(region_from_storefront(",foo"), "");
        assert_eq!(region_from_storefront("999999"), "");
        assert_eq!(region_from_storefront("999999-1,29"), "");
        assert_eq!(region_from_storefront("abc"), "");
        assert_eq!(region_from_storefront("12"), "");
    }

    #[test]
    fn storefront_region_resolves_metadata_and_falls_back_to_us() {
        assert_eq!(storefront_region("143441"), ("en_US", "America/New_York"));
        assert_eq!(
            storefront_region("143441-1,29"),
            ("en_US", "America/New_York")
        );
        assert_eq!(storefront_region("143462-1,31"), ("ja_JP", "Asia/Tokyo"));
        assert_eq!(storefront_region("143465"), ("zh_CN", "Asia/Shanghai"));
        assert_eq!(
            storefront_region("143480-2,31"),
            ("tr_TR", "Europe/Istanbul")
        );
        assert_eq!(storefront_region("143460"), ("en_AU", "Australia/Sydney"));
        assert_eq!(storefront_region("143507"), ("es_PE", "America/Lima"));
        assert_eq!(storefront_region("143561"), ("en_NG", "Africa/Lagos"));

        let fallback = ("en_US", "America/New_York");
        assert_eq!(storefront_region(""), fallback);
        assert_eq!(storefront_region("   "), fallback);
        assert_eq!(storefront_region("999999"), fallback);
        assert_eq!(storefront_region("999999-1,29"), fallback);
        assert_eq!(storefront_region("zz"), fallback);

        assert_eq!(storefront_locale("143462"), "ja_JP");
        assert_eq!(storefront_locale("unknown"), "en_US");
        assert_eq!(storefront_time_zone("143462"), "Asia/Tokyo");
        assert_eq!(storefront_time_zone("unknown"), "America/New_York");
        assert_eq!(storefront_timezone("143462"), "Asia/Tokyo");
        assert_eq!(storefront_locale_tag("143462"), "ja-JP");
        assert_eq!(storefront_locale_tag("143441"), "en-US");
        assert_eq!(storefront_locale_tag("unknown"), "en-US");
    }

    #[test]
    fn defaults_normalization_and_region_lookups() {
        assert_eq!(DEFAULT_STOREFRONT, "143441-1,29");
        assert_eq!(DEFAULT_STOREFRONT_ID, "143441");
        assert_eq!(DEFAULT_REGION, "us");
        assert_eq!(region_from_storefront(DEFAULT_STOREFRONT), "us");
        assert_eq!(region_from_storefront(DEFAULT_STOREFRONT_ID), "us");
        assert_eq!(
            storefront_region(DEFAULT_STOREFRONT),
            ("en_US", "America/New_York")
        );

        assert_eq!(normalize_storefront(""), DEFAULT_STOREFRONT);
        assert_eq!(normalize_storefront("   "), DEFAULT_STOREFRONT);
        assert_eq!(normalize_storefront(" 143462-1,31 "), "143462-1,31");

        assert_eq!(storefront_for_region("jp"), Some("143462"));
        assert_eq!(storefront_for_region("CN"), Some("143465"));
        assert_eq!(storefront_for_region(" us "), Some("143441"));
        assert_eq!(storefront_for_region("zz"), None);
        assert_eq!(storefront_for_region(""), None);

        assert_eq!(
            region_info("JP"),
            Some(RegionInfo {
                locale: "ja_JP",
                time_zone: "Asia/Tokyo",
            })
        );
        assert_eq!(region_info("zz"), None);
        assert_eq!(
            region_info_or_default("zz"),
            RegionInfo {
                locale: DEFAULT_LOCALE,
                time_zone: DEFAULT_TIME_ZONE,
            }
        );
    }

    #[test]
    fn known_storefront_ids_spot_checks() {
        let expectations = [
            ("143441", "us"),
            ("143442", "fr"),
            ("143443", "de"),
            ("143444", "gb"),
            ("143465", "cn"),
            ("143462", "jp"),
            ("143463", "hk"),
            ("143466", "kr"),
            ("143470", "tw"),
            ("143515", "mo"),
            ("143503", "br"),
            ("143561", "ng"),
        ];
        for (id, region) in expectations {
            assert_eq!(region_from_storefront(id), region);
        }
    }
}
