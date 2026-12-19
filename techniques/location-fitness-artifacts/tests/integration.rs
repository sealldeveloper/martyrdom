use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::AtomicBool,
    },
};

use martyrdom_location_fitness_artifacts::{
    CollectingSink, InputMessage, PLUGIN_ID, ParserConfig, PluginError, fit::fit_crc16, parse_input,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn make_input(path: &Path, source_path: &str, input_id: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".to_owned(), Value::String(source_path.to_owned()));
    InputMessage {
        input_id: input_id.to_owned(),
        object_id: None,
        staged_path: path.to_path_buf(),
        companions: Vec::new(),
        metadata,
    }
}

/// Convert WGS84 degrees to Garmin FIT sint32 semicircles.
fn deg_to_semicircles(deg: f64) -> i32 {
    (deg * (2_147_483_648.0 / 180.0)).round() as i32
}

/// Build a valid synthetic 14-byte-header Garmin `.fit` binary file containing:
/// - Global msg 0 (`file_id`): Garmin + product 3290
/// - Global msg 20 (`record`, local 1, with 2-byte developer field):
///   - Record 1: valid coords (37.7749, -122.4194), FIT timestamp 1079360530 (2024-03-14T14:22:10Z),
///     altitude 125.0 m, heart rate 152 bpm, speed 3.45 m/s, distance 1234.56 m
///   - Record 2: compressed timestamp header (+5s) with valid coords (37.7752, -122.4190)
///   - Record 3: invalid sentinel `0x7FFFFFFF` lat/lon (must be ignored)
/// - Global msg 18 (`session`, local 2, big-endian architecture = 1):
///   - Running session with start_time, total_elapsed_time 1800s, distance 5000m, calories 380, avg HR 155
fn build_synthetic_fit() -> Vec<u8> {
    let mut data = Vec::new();

    // --- Definition for local 0 -> global 0 (file_id), little-endian ---
    data.push(0x40); // Definition, local 0
    data.push(0x00); // reserved
    data.push(0x00); // little-endian
    data.extend_from_slice(&0u16.to_le_bytes()); // global msg 0
    data.push(2); // 2 fields
    data.extend_from_slice(&[1, 2, 0x84]); // manufacturer (uint16)
    data.extend_from_slice(&[2, 2, 0x84]); // product (uint16)

    // Data message for local 0 (file_id)
    data.push(0x00);
    data.extend_from_slice(&1u16.to_le_bytes()); // Garmin
    data.extend_from_slice(&3290u16.to_le_bytes()); // Forerunner

    // --- Definition for local 1 -> global 20 (record), little-endian, WITH developer data field ---
    data.push(0x40 | 0x20 | 0x01); // Definition + dev data flag + local 1
    data.push(0x00); // reserved
    data.push(0x00); // little-endian
    data.extend_from_slice(&20u16.to_le_bytes()); // global msg 20 (record)
    data.push(7); // 7 standard fields
    data.extend_from_slice(&[253, 4, 0x86]); // timestamp (uint32)
    data.extend_from_slice(&[0, 4, 0x85]); // position_lat (sint32)
    data.extend_from_slice(&[1, 4, 0x85]); // position_long (sint32)
    data.extend_from_slice(&[2, 2, 0x84]); // altitude (uint16)
    data.extend_from_slice(&[3, 1, 0x02]); // heart_rate (uint8)
    data.extend_from_slice(&[5, 4, 0x86]); // distance (uint32)
    data.extend_from_slice(&[6, 2, 0x84]); // speed (uint16)
    data.push(1); // 1 developer field
    data.extend_from_slice(&[0, 2, 0]); // dev field 0, size 2 bytes, dev_data_idx 0

    // FIT timestamp for 2024-03-14T14:22:10Z:
    // 2024-03-14T14:22:10Z unix = 1710426130; minus FIT_EPOCH (631065600) = 1079360530
    let fit_ts1: u32 = 1_079_360_530;
    let lat1 = deg_to_semicircles(37.7749);
    let lon1 = deg_to_semicircles(-122.4194);
    let alt_raw: u16 = ((125.0 + 500.0) * 5.0) as u16; // 3125 -> 125.0 m
    let dist_raw: u32 = 123_456; // 1234.56 m
    let speed_raw: u16 = 3450; // 3.45 m/s

    // Data message 1 (normal header, local 1)
    data.push(0x01);
    data.extend_from_slice(&fit_ts1.to_le_bytes());
    data.extend_from_slice(&lat1.to_le_bytes());
    data.extend_from_slice(&lon1.to_le_bytes());
    data.extend_from_slice(&alt_raw.to_le_bytes());
    data.push(152); // heart_rate
    data.extend_from_slice(&dist_raw.to_le_bytes());
    data.extend_from_slice(&speed_raw.to_le_bytes());
    data.extend_from_slice(&[0xAA, 0xBB]); // 2-byte developer field payload

    // Data message 2: compressed timestamp header on local 1 (+5 seconds -> fit_ts1 + 5)
    // fit_ts1 & 0x1F = 18; (18 + 5) = 23 => header = 0x80 | (1 << 5) | 23 = 0xB7
    let compressed_offset = ((fit_ts1 + 5) & 0x1F) as u8;
    data.push(0x80 | (1 << 5) | compressed_offset);
    data.extend_from_slice(&u32::MAX.to_le_bytes()); // field 253 invalid -> relies on compressed ts
    data.extend_from_slice(&deg_to_semicircles(37.7752).to_le_bytes());
    data.extend_from_slice(&deg_to_semicircles(-122.4190).to_le_bytes());
    data.extend_from_slice(&u16::MAX.to_le_bytes()); // invalid altitude sentinel
    data.push(u8::MAX); // invalid HR sentinel
    data.extend_from_slice(&u32::MAX.to_le_bytes()); // invalid distance sentinel
    data.extend_from_slice(&u16::MAX.to_le_bytes()); // invalid speed sentinel
    data.extend_from_slice(&[0x00, 0x00]); // dev field payload

    // Data message 3: invalid lat/lon sentinel (0x7FFFFFFF) -> must not emit geo.location
    data.push(0x01);
    data.extend_from_slice(&(fit_ts1 + 10).to_le_bytes());
    data.extend_from_slice(&i32::MAX.to_le_bytes());
    data.extend_from_slice(&i32::MAX.to_le_bytes());
    data.extend_from_slice(&alt_raw.to_le_bytes());
    data.push(150);
    data.extend_from_slice(&dist_raw.to_le_bytes());
    data.extend_from_slice(&speed_raw.to_le_bytes());
    data.extend_from_slice(&[0x00, 0x00]);

    // --- Definition for local 2 -> global 18 (session), BIG-ENDIAN (architecture = 1) ---
    data.push(0x42); // Definition, local 2
    data.push(0x00); // reserved
    data.push(0x01); // big-endian!
    data.extend_from_slice(&18u16.to_be_bytes()); // global msg 18 (session)
    data.push(8); // 8 fields
    data.extend_from_slice(&[253, 4, 0x86]); // timestamp
    data.extend_from_slice(&[2, 4, 0x86]); // start_time
    data.extend_from_slice(&[5, 1, 0x00]); // sport
    data.extend_from_slice(&[7, 4, 0x86]); // total_elapsed_time (ms)
    data.extend_from_slice(&[9, 4, 0x86]); // total_distance (cm)
    data.extend_from_slice(&[11, 2, 0x84]); // total_calories
    data.extend_from_slice(&[16, 1, 0x02]); // avg_heart_rate
    data.extend_from_slice(&[17, 1, 0x02]); // max_heart_rate

    // Data message for local 2 (session, big-endian)
    data.push(0x02);
    data.extend_from_slice(&(fit_ts1 + 1800).to_be_bytes()); // end timestamp
    data.extend_from_slice(&fit_ts1.to_be_bytes()); // start_time
    data.push(1); // running
    data.extend_from_slice(&1_800_000u32.to_be_bytes()); // 1800.0 s
    data.extend_from_slice(&500_000u32.to_be_bytes()); // 5000.0 m
    data.extend_from_slice(&380u16.to_be_bytes()); // 380 kcal
    data.push(155); // avg HR
    data.push(178); // max HR

    // Build 14-byte FIT header + data + 2-byte file CRC
    let mut file = Vec::with_capacity(14 + data.len() + 2);
    file.push(14); // header_size
    file.push(0x20); // protocol_version 2.0
    file.extend_from_slice(&2132u16.to_le_bytes()); // profile_version
    file.extend_from_slice(&(data.len() as u32).to_le_bytes()); // data_size
    file.extend_from_slice(b".FIT");
    let hdr_crc = fit_crc16(&file[..12]);
    file.extend_from_slice(&hdr_crc.to_le_bytes());
    file.extend_from_slice(&data);
    let file_crc = fit_crc16(&file);
    file.extend_from_slice(&file_crc.to_le_bytes());
    file
}

#[test]
fn parses_google_takeout_records_json_and_rejects_invalid_coords() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("Records.json");
    fs::write(
        &path,
        r#"{
          "locations": [
            {
              "latitudeE7": 377749295,
              "longitudeE7": -1224194155,
              "accuracy": 14,
              "altitude": 21,
              "velocity": 1.5,
              "source": "GPS",
              "deviceTag": 123456789,
              "timestamp": "2024-03-15T14:22:10.500Z",
              "activity": [
                {
                  "timestamp": "2024-03-15T14:22:00Z",
                  "activity": [
                    { "type": "STILL", "confidence": 20 },
                    { "type": "WALKING", "confidence": 85 }
                  ]
                }
              ]
            },
            {
              "latitudeE7": 950000000,
              "longitudeE7": -1224194155,
              "timestampMs": "1710512540000"
            },
            {
              "latitude": 0.0,
              "longitude": 0.0,
              "timestampMs": "1710512550000"
            },
            {
              "point": "geo:51.5074,-0.1278;u=8",
              "timestamp": "2024-03-15T15:00:00+00:00"
            }
          ]
        }"#,
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    let input = make_input(
        &path,
        "Takeout/Location History/Records.json",
        "in-google-records",
    );
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.geo_locations, 3);
    assert_eq!(stats.warnings, 1); // out-of-range lat 95.0 rejected
    assert_eq!(sink.artifacts.len(), 3);

    let first = &sink.artifacts[0];
    assert_eq!(first.artifact_type, "geo.location");
    assert_eq!(first.category, "geolocation");
    assert_eq!(first.sensitivity, "private");
    assert_eq!(first.timestamp.as_deref(), Some("2024-03-15T14:22:10.500Z"));
    assert!((first.attributes["latitude"].as_f64().unwrap() - 37.7749295).abs() < 1e-6);
    assert!((first.attributes["longitude"].as_f64().unwrap() - (-122.4194155)).abs() < 1e-6);
    assert_eq!(first.attributes["accuracy_m"].as_f64(), Some(14.0));
    assert_eq!(first.attributes["altitude_m"].as_f64(), Some(21.0));
    assert_eq!(first.attributes["speed_mps"].as_f64(), Some(1.5));
    assert_eq!(first.attributes["location_kind"].as_str(), Some("google_location_record"));
    assert_eq!(first.attributes["activity_type"].as_str(), Some("WALKING"));
    assert_eq!(first.attributes["device_tag"].as_str(), Some("123456789"));
    assert_eq!(first.provenance.parser, PLUGIN_ID);
    assert_eq!(first.provenance.sha256.len(), 64);

    // Valid (0.0, 0.0) explicitly present is preserved.
    let second = &sink.artifacts[1];
    assert_eq!(second.attributes["latitude"].as_f64(), Some(0.0));
    assert_eq!(second.attributes["longitude"].as_f64(), Some(0.0));
    assert_eq!(second.timestamp.as_deref(), Some("2024-03-15T14:22:30Z"));

    // geo:lat,lon URI parsed accurately.
    let third = &sink.artifacts[2];
    assert!((third.attributes["latitude"].as_f64().unwrap() - 51.5074).abs() < 1e-6);
    assert!((third.attributes["longitude"].as_f64().unwrap() - (-0.1278)).abs() < 1e-6);
}

#[test]
fn parses_google_semantic_location_history_and_timeline_json() {
    let dir = TempDir::new().unwrap();
    let semantic_path = dir.path().join("2024_JANUARY.json");
    fs::write(
        &semantic_path,
        r#"{
          "timelineObjects": [
            {
              "placeVisit": {
                "location": {
                  "latitudeE7": 407484405,
                  "longitudeE7": -739856644,
                  "placeId": "ChIJaXQRs6lZwokRY6EFpJnhNNE",
                  "address": "20 W 34th St, New York, NY 10001",
                  "name": "Empire State Building"
                },
                "duration": {
                  "startTimestamp": "2024-01-10T15:00:00Z",
                  "endTimestamp": "2024-01-10T16:30:00Z"
                }
              }
            },
            {
              "placeVisit": {
                "location": {
                  "name": "Unnamed Indoor Cafe",
                  "placeId": "ChIJnoCoords"
                },
                "duration": {
                  "startTimestamp": "2024-01-10T17:00:00Z",
                  "endTimestamp": "2024-01-10T17:30:00Z"
                }
              }
            },
            {
              "activitySegment": {
                "startLocation": { "latitudeE7": 407484405, "longitudeE7": -739856644 },
                "endLocation": { "latitudeE7": 407580000, "longitudeE7": -739855000 },
                "duration": {
                  "startTimestamp": "2024-01-10T16:30:00Z",
                  "endTimestamp": "2024-01-10T16:50:00Z"
                },
                "activityType": "WALKING",
                "distance": 1200,
                "waypointPath": {
                  "waypoints": [
                    { "latE7": 407530000, "lngE7": -739856000 }
                  ]
                }
              }
            }
          ]
        }"#,
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    let input = make_input(
        &semantic_path,
        "Takeout/Location History/Semantic Location History/2024/2024_JANUARY.json",
        "in-semantic",
    );
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    // 1 placeVisit geo + 3 activitySegment geo (start, waypoint, end) = 4 geo.location
    // 1 coord-less placeVisit health + 1 activitySegment summary health = 2 health.activity_record
    assert_eq!(stats.geo_locations, 4);
    assert_eq!(stats.health_records, 2);

    let pv = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("location_kind").and_then(Value::as_str) == Some("google_place_visit"))
        .unwrap();
    assert_eq!(pv.attributes["place_name"].as_str(), Some("Empire State Building"));
    assert_eq!(pv.attributes["place_id"].as_str(), Some("ChIJaXQRs6lZwokRY6EFpJnhNNE"));
    assert_eq!(pv.attributes["duration_seconds"].as_f64(), Some(5400.0));

    let pv_no_coords = sink
        .artifacts
        .iter()
        .find(|a| {
            a.artifact_type == "health.activity_record"
                && a.attributes.get("record_type").and_then(Value::as_str) == Some("place_visit")
        })
        .unwrap();
    assert_eq!(pv_no_coords.category, "health");
    assert_eq!(pv_no_coords.attributes["place_name"].as_str(), Some("Unnamed Indoor Cafe"));

    // Modern on-device Timeline.json test
    let timeline_path = dir.path().join("Timeline.json");
    fs::write(
        &timeline_path,
        r#"{
          "semanticSegments": [
            {
              "startTime": "2024-06-01T08:00:00-07:00",
              "endTime": "2024-06-01T09:00:00-07:00",
              "visit": {
                "topCandidate": {
                  "placeId": "ChIJmodern",
                  "semanticType": "HOME",
                  "placeLocation": { "latLng": "37.7749°, -122.4194°" }
                }
              },
              "timelinePath": [
                { "point": "37.7750°, -122.4195°", "time": "2024-06-01T08:15:00-07:00" }
              ]
            }
          ],
          "rawSignals": [
            {
              "position": {
                "LatLng": "geo:37.7751,-122.4196",
                "timestamp": "2024-06-01T08:20:00-07:00",
                "accuracyMeters": 12.5,
                "source": "GPS"
              }
            }
          ]
        }"#,
    )
    .unwrap();

    let mut sink2 = CollectingSink::default();
    let input2 = make_input(&timeline_path, "Timeline.json", "in-timeline");
    let stats2 = parse_input(
        &input2,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink2,
    )
    .unwrap();
    assert_eq!(stats2.geo_locations, 3);
    assert_eq!(sink2.artifacts[0].timestamp.as_deref(), Some("2024-06-01T15:00:00Z"));
    assert_eq!(
        sink2.artifacts[0].attributes["source_timezone"].as_str(),
        Some("UTC-07:00")
    );
}

#[test]
fn parses_synthetic_garmin_fit_binary_file() {
    let dir = TempDir::new().unwrap();
    let fit_path = dir.path().join("morning_run.fit");
    fs::write(&fit_path, build_synthetic_fit()).unwrap();

    let mut sink = CollectingSink::default();
    let input = make_input(&fit_path, "Garmin/Activities/morning_run.fit", "in-fit");
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.warnings, 0);
    assert_eq!(stats.geo_locations, 2); // record 3 has 0x7FFFFFFF sentinel -> ignored
    assert_eq!(stats.health_records, 1); // big-endian session

    let pt1 = &sink.artifacts[0];
    assert_eq!(pt1.artifact_type, "geo.location");
    assert_eq!(pt1.attributes["location_kind"].as_str(), Some("garmin_fit_point"));
    assert_eq!(pt1.attributes["source_app"].as_str(), Some("garmin_fit"));
    assert_eq!(pt1.timestamp.as_deref(), Some("2024-03-14T14:22:10Z"));
    assert!((pt1.attributes["latitude"].as_f64().unwrap() - 37.7749).abs() < 1e-6);
    assert!((pt1.attributes["longitude"].as_f64().unwrap() - (-122.4194)).abs() < 1e-6);
    assert!((pt1.attributes["altitude_m"].as_f64().unwrap() - 125.0).abs() < 1e-6);
    assert_eq!(pt1.attributes["heart_rate_bpm"].as_u64(), Some(152));
    assert!((pt1.attributes["speed_mps"].as_f64().unwrap() - 3.45).abs() < 1e-6);
    assert!((pt1.attributes["distance_m"].as_f64().unwrap() - 1234.56).abs() < 1e-6);
    assert_eq!(pt1.attributes["device_tag"].as_str(), Some("garmin:3290"));

    // Record 2 used compressed timestamp header (+5s) and invalid sentinels for optional fields
    let pt2 = &sink.artifacts[1];
    assert_eq!(pt2.timestamp.as_deref(), Some("2024-03-14T14:22:15Z"));
    assert!(pt2.attributes.get("altitude_m").is_none());
    assert!(pt2.attributes.get("heart_rate_bpm").is_none());

    // Session (global msg 18, big-endian)
    let sess = &sink.artifacts[2];
    assert_eq!(sess.artifact_type, "health.activity_record");
    assert_eq!(sess.category, "health");
    assert_eq!(sess.attributes["record_type"].as_str(), Some("fit_session"));
    assert_eq!(sess.attributes["activity_type"].as_str(), Some("running"));
    assert_eq!(sess.attributes["start_time"].as_str(), Some("2024-03-14T14:22:10Z"));
    assert_eq!(sess.attributes["end_time"].as_str(), Some("2024-03-14T14:52:10Z"));
    assert_eq!(sess.attributes["duration_seconds"].as_f64(), Some(1800.0));
    assert_eq!(sess.attributes["distance_m"].as_f64(), Some(5000.0));
    assert_eq!(sess.attributes["energy_kcal"].as_f64(), Some(380.0));
    assert_eq!(sess.attributes["heart_rate_avg"].as_f64(), Some(155.0));
    assert_eq!(sess.attributes["heart_rate_max"].as_f64(), Some(178.0));
}

#[test]
fn parses_tcx_track_with_heart_rate_and_rejects_bad_coords() {
    let dir = TempDir::new().unwrap();
    let tcx_path = dir.path().join("ride.tcx");
    fs::write(
        &tcx_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
        <TrainingCenterDatabase xmlns="http://www.garmin.com/xmlschemas/TrainingCenterDatabase/v2">
          <Activities>
            <Activity Sport="Biking">
              <Id>2024-04-01T07:00:00Z</Id>
              <Lap StartTime="2024-04-01T07:00:00Z">
                <TotalTimeSeconds>600.0</TotalTimeSeconds>
                <DistanceMeters>3200.5</DistanceMeters>
                <Calories>145</Calories>
                <AverageHeartRateBpm><Value>142</Value></AverageHeartRateBpm>
                <MaximumHeartRateBpm><Value>168</Value></MaximumHeartRateBpm>
                <Track>
                  <Trackpoint>
                    <Time>2024-04-01T07:00:05Z</Time>
                    <Position>
                      <LatitudeDegrees>47.6062</LatitudeDegrees>
                      <LongitudeDegrees>-122.3321</LongitudeDegrees>
                    </Position>
                    <AltitudeMeters>54.2</AltitudeMeters>
                    <DistanceMeters>45.0</DistanceMeters>
                    <HeartRateBpm><Value>138</Value></HeartRateBpm>
                    <Extensions><TPX><Speed>7.2</Speed></TPX></Extensions>
                  </Trackpoint>
                  <Trackpoint>
                    <Time>2024-04-01T07:00:10Z</Time>
                    <Position>
                      <LatitudeDegrees>99.5</LatitudeDegrees>
                      <LongitudeDegrees>-122.3321</LongitudeDegrees>
                    </Position>
                  </Trackpoint>
                </Track>
              </Lap>
              <Creator><Name>Edge 530</Name></Creator>
            </Activity>
          </Activities>
        </TrainingCenterDatabase>"#,
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    let input = make_input(&tcx_path, "workouts/ride.tcx", "in-tcx");
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.geo_locations, 1);
    assert_eq!(stats.health_records, 1);
    assert_eq!(stats.warnings, 1); // out-of-range lat 99.5 rejected

    let tp = &sink.artifacts[0];
    assert_eq!(tp.attributes["location_kind"].as_str(), Some("tcx_trackpoint"));
    assert_eq!(tp.attributes["heart_rate_bpm"].as_u64(), Some(138));
    assert_eq!(tp.attributes["speed_mps"].as_f64(), Some(7.2));
    assert_eq!(tp.attributes["activity_type"].as_str(), Some("Biking"));

    let act = &sink.artifacts[1];
    assert_eq!(act.artifact_type, "health.activity_record");
    assert_eq!(act.attributes["record_type"].as_str(), Some("tcx_activity"));
    assert_eq!(act.attributes["distance_m"].as_f64(), Some(3200.5));
    assert_eq!(act.attributes["energy_kcal"].as_f64(), Some(145.0));
    assert_eq!(act.attributes["heart_rate_avg"].as_f64(), Some(142.0));
    assert_eq!(act.attributes["device"].as_str(), Some("Edge 530"));
}

#[test]
fn parses_apple_health_gpx_workout_route() {
    let dir = TempDir::new().unwrap();
    let gpx_path = dir.path().join("route_2024-03-15.gpx");
    fs::write(
        &gpx_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
        <gpx version="1.1" creator="Apple Health Export">
          <trk>
            <name>Route 2024-03-15</name>
            <trkseg>
              <trkpt lat="37.3346" lon="-122.0090">
                <ele>18.4</ele>
                <time>2024-03-15T18:01:02Z</time>
                <extensions>
                  <speed>2.85</speed>
                  <hAcc>4.2</hAcc>
                  <vAcc>3.1</vAcc>
                  <course>92.5</course>
                </extensions>
              </trkpt>
            </trkseg>
          </trk>
        </gpx>"#,
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    let input = make_input(
        &gpx_path,
        "apple_health_export/workout-routes/route_2024-03-15.gpx",
        "in-gpx",
    );
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.geo_locations, 1);
    let pt = &sink.artifacts[0];
    assert_eq!(pt.artifact_type, "geo.location");
    assert_eq!(pt.attributes["location_kind"].as_str(), Some("apple_health_route"));
    assert_eq!(pt.attributes["source_app"].as_str(), Some("apple_health"));
    assert_eq!(pt.attributes["accuracy_m"].as_f64(), Some(4.2));
    assert_eq!(pt.attributes["speed_mps"].as_f64(), Some(2.85));
    assert_eq!(pt.attributes["altitude_m"].as_f64(), Some(18.4));
    assert_eq!(pt.attributes["track_name"].as_str(), Some("Route 2024-03-15"));
}

#[test]
fn parses_apple_health_export_xml_streaming_and_caps_and_rejects_xxe() {
    let dir = TempDir::new().unwrap();
    let xml_path = dir.path().join("export.xml");
    fs::write(
        &xml_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE HealthData [
          <!ELEMENT HealthData (Record*, Workout*)>
        ]>
        <HealthData locale="en_US">
          <Record type="HKQuantityTypeIdentifierHeartRate" sourceName="Apple Watch" unit="count/min" value="72" startDate="2024-03-15 08:00:00 -0700" endDate="2024-03-15 08:00:00 -0700" device="Watch7,1"/>
          <Record type="HKQuantityTypeIdentifierStepCount" sourceName="iPhone" unit="count" value="540" startDate="2024-03-15 08:05:00 -0700" endDate="2024-03-15 08:15:00 -0700"/>
          <Record type="HKCategoryTypeIdentifierSleepAnalysis" sourceName="Apple Watch" value="HKCategoryValueSleepAnalysisAsleepCore" startDate="2024-03-15 01:00:00 -0700" endDate="2024-03-15 03:30:00 -0700"/>
          <Record type="HKQuantityTypeIdentifierBodyMass" sourceName="Scale" unit="kg" value="75" startDate="2024-03-15 07:00:00 -0700" endDate="2024-03-15 07:00:00 -0700"/>
          <Workout workoutActivityType="HKWorkoutActivityTypeRunning" duration="30.5" durationUnit="min" totalDistance="5.2" totalDistanceUnit="km" totalEnergyBurned="340" totalEnergyBurnedUnit="kcal" sourceName="Apple Watch" device="Watch7,1" startDate="2024-03-15 09:00:00 -0700" endDate="2024-03-15 09:30:30 -0700">
            <WorkoutStatistics type="HKQuantityTypeIdentifierHeartRate" average="158" maximum="179" unit="count/min"/>
          </Workout>
        </HealthData>"#,
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    let input = make_input(&xml_path, "apple_health_export/export.xml", "in-ah");
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    // 3 key records (BodyMass ignored) + 1 Workout = 4 health records
    assert_eq!(stats.health_records, 4);
    assert!(!stats.truncated);

    let workout = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["record_type"].as_str() == Some("workout"))
        .unwrap();
    assert_eq!(workout.attributes["activity_type"].as_str(), Some("HKWorkoutActivityTypeRunning"));
    assert_eq!(workout.attributes["duration_seconds"].as_f64(), Some(1830.0));
    assert_eq!(workout.attributes["distance_m"].as_f64(), Some(5200.0));
    assert_eq!(workout.attributes["energy_kcal"].as_f64(), Some(340.0));
    assert_eq!(workout.attributes["heart_rate_avg"].as_f64(), Some(158.0));
    assert_eq!(workout.attributes["source_name"].as_str(), Some("Apple Watch"));
    assert_eq!(workout.timestamp.as_deref(), Some("2024-03-15T16:00:00Z"));

    // Verify maxRecords cap stops cleanly
    let mut capped_sink = CollectingSink::default();
    let capped_cfg = ParserConfig {
        max_records: 2,
        ..ParserConfig::default()
    };
    let capped_stats = parse_input(
        &input,
        &capped_cfg,
        Arc::new(AtomicBool::new(false)),
        &mut capped_sink,
    )
    .unwrap();
    assert_eq!(capped_stats.artifacts, 2);
    assert!(capped_stats.truncated);

    // Verify DTD entity expansion / XXE is strictly rejected
    let xxe_path = dir.path().join("xxe_export.xml");
    fs::write(
        &xxe_path,
        r#"<?xml version="1.0"?>
        <!DOCTYPE HealthData [
          <!ENTITY xxe SYSTEM "file:///etc/passwd">
        ]>
        <HealthData><Record type="HKQuantityTypeIdentifierHeartRate" value="&xxe;"/></HealthData>"#,
    )
    .unwrap();
    let xxe_input = make_input(&xxe_path, "apple_health_export/export.xml", "in-xxe");
    let err = parse_input(
        &xxe_input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsafeXml));
    assert_eq!(err.code(), "UNSAFE_XML");
}

#[test]
fn rejects_symlinks_and_respects_cancellation() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("real.gpx");
    fs::write(
        &target,
        r#"<gpx version="1.1"><wpt lat="10.0" lon="20.0"/></gpx>"#,
    )
    .unwrap();

    #[cfg(unix)]
    {
        let link = dir.path().join("link.gpx");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let input = make_input(&link, "link.gpx", "in-sym");
        let err = parse_input(
            &input,
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut CollectingSink::default(),
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::UnsupportedInput));
    }

    // Cancellation
    let input = make_input(&target, "real.gpx", "in-cancel");
    let err = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");
}

#[test]
fn full_plugin_v1_jsonl_subprocess_roundtrip() {
    let dir = TempDir::new().unwrap();
    let fit_path = dir.path().join("run.fit");
    fs::write(&fit_path, build_synthetic_fit()).unwrap();
    let records_path = dir.path().join("Records.json");
    fs::write(
        &records_path,
        r#"{"locations":[{"latitudeE7":377749000,"longitudeE7":-1224194000,"timestamp":"2024-03-15T12:00:00Z"}]}"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-location-fitness-artifacts");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-test-1",
                "config": {
                    "maxInputBytes": 16777216,
                    "maxRecords": 1000,
                    "maxHealthRecords": 500
                }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "in-1",
                "staged_path": fit_path,
                "metadata": { "source_path": "Garmin/Activities/run.fit" }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "in-2",
                "staged_path": records_path,
                "metadata": { "source_path": "Takeout/Location History/Records.json" }
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    }

    let stdout = child.stdout.take().unwrap();
    let frames: Vec<Value> = BufReader::new(stdout)
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect();

    let status = child.wait().unwrap();
    assert!(status.success());

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["plugin_version"], "0.1.0");

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    // 2 geo + 1 session from FIT, 1 geo from Records.json
    assert_eq!(artifacts.len(), 4);

    let completes: Vec<&Value> = frames.iter().filter(|f| f["type"] == "complete").collect();
    assert_eq!(completes.len(), 2);
    assert_eq!(completes[0]["input_id"], "in-1");
    assert_eq!(completes[0]["stats"]["geo_locations"], 2);
    assert_eq!(completes[0]["stats"]["health_records"], 1);
    assert_eq!(completes[1]["input_id"], "in-2");
    assert_eq!(completes[1]["stats"]["geo_locations"], 1);
}

#[test]
fn parses_standard_gpx_waypoints_routes_tracks_and_rejects_dtd() {
    let dir = TempDir::new().unwrap();
    let gpx_path = dir.path().join("hike.gpx");
    fs::write(
        &gpx_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
        <gpx version="1.1" creator="Garmin GPSMAP" xmlns:gpxtpx="http://www.garmin.com/xmlschemas/TrackPointExtension/v1">
          <wpt lat="45.5152" lon="-122.6784"><name>Trailhead</name><ele>150.0</ele><time>2024-05-01T08:00:00Z</time></wpt>
          <rte><name>Ridge Loop</name><rtept lat="45.5200" lon="-122.6800"><name>Turn 1</name></rtept></rte>
          <trk>
            <name>Morning Hike</name>
            <trkseg>
              <trkpt lat="45.5250" lon="-122.6850">
                <ele>320.5</ele>
                <time>2024-05-01T08:30:00Z</time>
                <extensions>
                  <gpxtpx:TrackPointExtension><gpxtpx:hr>134</gpxtpx:hr></gpxtpx:TrackPointExtension>
                </extensions>
              </trkpt>
              <trkpt lat="120.0" lon="-122.6850"/>
            </trkseg>
          </trk>
        </gpx>"#,
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    let input = make_input(&gpx_path, "tracks/hike.gpx", "in-std-gpx");
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.geo_locations, 3);
    assert_eq!(stats.warnings, 1); // lat 120.0 rejected
    assert_eq!(sink.artifacts[0].attributes["location_kind"].as_str(), Some("gpx_trackpoint"));
    assert_eq!(sink.artifacts[0].attributes["place_name"].as_str(), Some("Trailhead"));
    assert_eq!(sink.artifacts[1].attributes["track_name"].as_str(), Some("Ridge Loop"));
    assert_eq!(sink.artifacts[2].attributes["track_name"].as_str(), Some("Morning Hike"));
    assert_eq!(sink.artifacts[2].attributes["heart_rate_bpm"].as_u64(), Some(134));

    // Reject DOCTYPE in GPX
    let bad_gpx = dir.path().join("dtd.gpx");
    fs::write(
        &bad_gpx,
        r#"<?xml version="1.0"?><!DOCTYPE gpx><gpx version="1.1"><wpt lat="1.0" lon="2.0"/></gpx>"#,
    )
    .unwrap();
    let err = parse_input(
        &make_input(&bad_gpx, "dtd.gpx", "in-dtd-gpx"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsafeXml));
}

#[test]
fn subprocess_rejects_unknown_config_key_and_handles_cancel() {
    let bin = env!("CARGO_BIN_EXE_martyrdom-location-fitness-artifacts");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-bad-cfg",
                "config": { "untrustedKey": "secretValue" }
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type": "cancel"})).unwrap();
        writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    }

    let stdout = child.stdout.take().unwrap();
    let frames: Vec<Value> = BufReader::new(stdout)
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect();
    assert!(child.wait().unwrap().success());
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    let msg = frames[0]["message"].as_str().unwrap();
    assert!(!msg.contains("untrustedKey"));
    assert!(!msg.contains("secretValue"));
}
