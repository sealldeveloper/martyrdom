"""Synthetic user-attribute schema checks only; no registry hive or API access."""
import copy
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[1]


class MetadataSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads((ROOT / 'schemas/os.account.metadata.v1.json').read_text())
        Draft202012Validator.check_schema(cls.schema)
        cls.validator = Draft202012Validator(cls.schema)
        cls.example = json.loads((ROOT / 'expected/synthetic-account.json').read_text())

    def known(self, count):
        value = copy.deepcopy(self.example)
        value['security_question_count'] = str(count)
        if count:
            value['security_questions'] = ['Synthetic question?'] * count
        else:
            value.pop('security_questions', None)
        return value

    def reject(self, value):
        with self.assertRaises(ValidationError):
            self.validator.validate(value)

    def test_safe_expected_fixture_and_all_canonical_counts_zero_through_64(self):
        self.validator.validate(self.example)
        self.assertEqual(self.schema['properties']['security_question_count']['enum'], [str(n) for n in range(65)])
        for count in range(65):
            with self.subTest(count=count):
                self.validator.validate(self.known(count))

    def test_out_of_range_noncanonical_and_wrong_type_counts_are_rejected(self):
        for count in ['65', '999', '-1', '00', '01', '1.0', 1, None]:
            with self.subTest(count=count):
                value = self.known(1)
                value['security_question_count'] = count
                self.reject(value)

    def test_known_count_requires_exact_text_cardinality(self):
        for count, length in [(1, 0), (1, 2), (2, 1), (64, 63), (64, 65)]:
            with self.subTest(count=count, length=length):
                value = self.known(count)
                value['security_questions'] = ['Synthetic question?'] * length
                self.reject(value)
        value = self.known(1)
        value.pop('security_questions')
        self.reject(value)
        value = self.known(0)
        value['security_questions'] = []  # Runtime omits a text list for known zero.
        self.reject(value)

    def test_unknown_count_omits_numeric_and_text_fields(self):
        value = copy.deepcopy(self.example)
        value.update(security_question_count_known=False, security_question_processing_state='UNPARSED_FORMAT')
        self.reject(value)
        value.pop('security_question_count')
        self.reject(value)
        value.pop('security_questions')
        self.validator.validate(value)
        value['security_question_count'] = '0'
        self.reject(value)

    def test_missing_fixed_record_cannot_reintroduce_unobserved_zero_defaults(self):
        value = copy.deepcopy(self.example)
        value.update(fixed_record_processing_state='MISSING', fixed_record_known=False, account_control_known=False, status='unknown')
        for key in ('account_control_raw', 'flags', 'login_count', 'bad_password_count'):
            value.pop(key)
        self.validator.validate(value)
        for key, default in [('account_control_raw', '0'), ('flags', []), ('login_count', '0'), ('bad_password_count', '0')]:
            with self.subTest(key=key):
                changed = dict(value)
                changed[key] = default
                self.reject(changed)


class ProfileMetadataSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schema = json.loads((ROOT / 'schemas/os.user_profile.metadata.v1.json').read_text())
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(schema)

    def example(self):
        value = {
            'id': 'synthetic-profile', 'sid': 'S-1-5-21-1-2-3-1001',
            'profile_load_time_state': 'COMPLETE_RAW', 'profile_load_time_raw_known': True,
            'profile_unload_time_state': 'COMPLETE_RAW', 'profile_unload_time_raw_known': True,
            'profile_time_semantics': 'Recorded ProfileList configuration timestamps; not proof of interactive logon, logoff or session duration',
            'timestamps': {'profile_key_last_write': {}, 'profile_load': {'raw': '133444736000000000', 'encoding': 'windows-filetime'}, 'profile_unload': {'raw': '133444736600000000', 'encoding': 'windows-filetime'}},
            'source_fields': [],
        }
        for role, name, offset in [('profile_load_high', 'ProfileLoadTimeHigh', 8192), ('profile_load_low', 'ProfileLoadTimeLow', 8448), ('profile_unload_high', 'ProfileUnloadTimeHigh', 12288), ('profile_unload_low', 'ProfileUnloadTimeLow', 12544)]:
            value['source_fields'].append({'role': role, 'hive': 'SOFTWARE', 'registry_key': 'SyntheticProfileListKey', 'registry_value': name, 'byte_offset': offset})
        return value

    def reject(self, value):
        with self.assertRaises(ValidationError):
            self.validator.validate(value)

    def test_complete_pairs_require_both_value_cell_provenance_references(self):
        value = self.example()
        self.validator.validate(value)
        value['source_fields'].pop()
        self.reject(value)
        value = self.example()
        value['source_fields'][0]['registry_value'] = None
        self.reject(value)
        value = self.example()
        value['profile_load_time_raw_known'] = False
        self.reject(value)

    def test_unknown_pairs_cannot_have_fabricated_zero_timestamps(self):
        for state in ['NOT_PRESENT_IN_SELECTED_RECORD', 'INCOMPLETE_PAIR', 'UNSUPPORTED_COMPONENT']:
            with self.subTest(state=state):
                value = self.example()
                value['profile_load_time_state'] = state
                value['profile_load_time_raw_known'] = False
                self.reject(value)  # Old complete-role timestamp must be removed.
                value['timestamps'].pop('profile_load')
                self.validator.validate(value)
                value['timestamps']['profile_load'] = {'raw': '0', 'encoding': 'windows-filetime'}
                self.reject(value)

    def test_observed_sentinels_keep_raw_but_cannot_invent_normalized_utc(self):
        for raw in ['0', '18446744073709551615']:
            with self.subTest(raw=raw):
                value = self.example()
                value['timestamps']['profile_unload']['raw'] = raw
                self.validator.validate(value)
                value['timestamps']['profile_unload']['normalized'] = '2023-11-14T22:13:20Z'
                self.reject(value)


if __name__ == '__main__':
    unittest.main()
