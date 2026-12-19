/// Validate WGS84 latitude and longitude values.
/// Rejects NaN, infinity, latitude outside `-90.0..=90.0`, and longitude outside `-180.0..=180.0`.
pub fn validate_coords(lat: f64, lon: f64) -> Option<(f64, f64)> {
    if !lat.is_finite() || !lon.is_finite() {
        return None;
    }
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return None;
    }
    Some((lat, lon))
}

/// Convert Google E7 integer coordinates (degrees * 1e7) to validated WGS84 degrees.
pub fn e7_to_coords(lat_e7: i64, lon_e7: i64) -> Option<(f64, f64)> {
    let lat = (lat_e7 as f64) / 1e7;
    let lon = (lon_e7 as f64) / 1e7;
    validate_coords(lat, lon)
}

/// Convert a Garmin FIT `sint32` semicircle coordinate to degrees (`val * 180.0 / 2^31`).
/// Rejects the FIT invalid sentinel `0x7FFF_FFFF` (`i32::MAX`).
pub fn semicircles_to_degrees(semicircles: i32) -> Option<f64> {
    if semicircles == i32::MAX {
        return None;
    }
    let deg = (f64::from(semicircles)) * (180.0 / 2_147_483_648.0);
    deg.is_finite().then_some(deg)
}

/// Parse a coordinate string in `geo:lat,lon[;params]` or modern Google Timeline
/// `"37.7749°, -122.4194°"` / `"37.7749, -122.4194"` format into validated WGS84 coordinates.
pub fn parse_coord_string(raw: &str) -> Option<(f64, f64)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    let body = trimmed
        .strip_prefix("geo:")
        .or_else(|| trimmed.strip_prefix("GEO:"))
        .unwrap_or(trimmed);
    // Strip optional RFC 5870 parameters like `;u=10` or `;crs=wgs84`.
    let coords_part = body.split(';').next().unwrap_or(body);
    let mut parts = coords_part.split(',');
    let lat_str = parts.next()?.trim().trim_end_matches('°').trim();
    let lon_str = parts.next()?.trim().trim_end_matches('°').trim();
    // Optional third altitude part is allowed in geo:lat,lon,alt, reject 4+ parts.
    let _maybe_alt = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let lat = lat_str.parse::<f64>().ok()?;
    let lon = lon_str.parse::<f64>().ok()?;
    validate_coords(lat, lon)
}

/// Helper to insert a finite `f64` as a strict JSON number into a `serde_json::Map`.
pub fn insert_f64(map: &mut serde_json::Map<String, serde_json::Value>, key: &str, val: f64) {
    if let Some(num) = serde_json::Number::from_f64(val) {
        map.insert(key.to_owned(), serde_json::Value::Number(num));
    }
}

/// Helper to insert a non-empty trimmed string into a `serde_json::Map`.
pub fn insert_str(map: &mut serde_json::Map<String, serde_json::Value>, key: &str, val: &str) {
    let trimmed = val.trim();
    if !trimmed.is_empty() {
        map.insert(key.to_owned(), serde_json::Value::String(trimmed.to_owned()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_wgs84_bounds() {
        assert_eq!(validate_coords(37.7749, -122.4194), Some((37.7749, -122.4194)));
        assert_eq!(validate_coords(0.0, 0.0), Some((0.0, 0.0)));
        assert_eq!(validate_coords(90.0, -180.0), Some((90.0, -180.0)));
        assert_eq!(validate_coords(-90.0, 180.0), Some((-90.0, 180.0)));
        assert!(validate_coords(90.0001, 0.0).is_none());
        assert!(validate_coords(-90.1, 0.0).is_none());
        assert!(validate_coords(0.0, 180.1).is_none());
        assert!(validate_coords(0.0, -180.1).is_none());
        assert!(validate_coords(f64::NAN, 0.0).is_none());
        assert!(validate_coords(0.0, f64::INFINITY).is_none());
    }

    #[test]
    fn parses_geo_uri_and_degree_strings() {
        assert_eq!(
            parse_coord_string("geo:37.7749,-122.4194;u=15"),
            Some((37.7749, -122.4194))
        );
        assert_eq!(
            parse_coord_string("37.7749°, -122.4194°"),
            Some((37.7749, -122.4194))
        );
        assert!(parse_coord_string("geo:95.0,-122.4194").is_none());
    }

    #[test]
    fn converts_semicircles_and_rejects_sentinel() {
        assert!(semicircles_to_degrees(i32::MAX).is_none());
        let deg = semicircles_to_degrees(1_073_741_824).unwrap();
        assert!((deg - 90.0).abs() < 1e-9);
        let neg = semicircles_to_degrees(-1_073_741_824).unwrap();
        assert!((neg + 90.0).abs() < 1e-9);
    }
}
