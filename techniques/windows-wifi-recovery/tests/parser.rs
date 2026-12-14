use martyrdom_windows_dpapi::{decrypt_wlan_key_material, parse_classic_dpapi_blob_metadata};

const MASTER_KEY_HEX: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";
const KEY_MATERIAL_HEX: &str = "01000000D08C9DDF0115D1118C7A00C04FC297EB0100000033F19F5EE340BE4A8A2E2B4E62BD0CC600000000020000000000106600000001000020000000DEADBEEFCAFEBABE0011223344556677DEADBEEFCAFEBABE0011223344556677000000000E8000000002000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000051E2C9E20723EF48230A95FCEBBA31AF8BC567EDABBBD958F6E42E4CCE9236C240000000538815E34921B886D09A9CEAD4024E596A73C9C3B53E37A4481D05D7097751049323C613F78C8BD0D8A3AAAB8BF9FBC966E87526245734D0C781DFE0214B1D70";

#[test]
fn independent_impacket_oracle_vector_is_authenticated() {
    let key: [u8; 64] = hex::decode(MASTER_KEY_HEX).unwrap().try_into().unwrap();
    let metadata =
        parse_classic_dpapi_blob_metadata(&hex::decode(KEY_MATERIAL_HEX).unwrap()).unwrap();
    assert_eq!(
        metadata.masterkey_guid,
        "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"
    );
    let secret = decrypt_wlan_key_material(KEY_MATERIAL_HEX, &key).unwrap();
    assert_eq!(secret.as_str(), "CorrectHorseBatteryStaple");
    assert!(decrypt_wlan_key_material(KEY_MATERIAL_HEX, &[0; 64]).is_err());
    let mut damaged = KEY_MATERIAL_HEX.to_owned();
    damaged.replace_range(damaged.len() - 2.., "00");
    assert!(decrypt_wlan_key_material(&damaged, &key).is_err());
}
