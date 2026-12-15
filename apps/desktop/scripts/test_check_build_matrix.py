import unittest
import check_build_matrix as matrix


class MatrixTests(unittest.TestCase):
    def records(self):
        return [{'platform': system, 'arch': arch, 'runner': 'fixture'}
                for system, arch in sorted(matrix.EXPECTED)]

    def test_complete_matrix(self):
        result = matrix.coverage(self.records())
        self.assertTrue(result['full_native_matrix'])
        self.assertEqual(len(result['targets']), 6)
        self.assertEqual(result['missing'], [])

    def test_partial_is_explicitly_not_full(self):
        result = matrix.coverage(self.records()[:2])
        self.assertFalse(result['full_native_matrix'])
        self.assertEqual(len(result['missing']), 4)

    def test_duplicate_rejected(self):
        rows = self.records()
        rows[-1] = rows[0]
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            matrix.coverage(rows)

    def test_unknown_architecture_rejected(self):
        rows = self.records()
        rows[0]['arch'] = 'armv7'
        with self.assertRaisesRegex(ValueError, 'Unsupported'):
            matrix.coverage(rows)

    def test_invalid_shape_rejected(self):
        for rows in ([], {}, [None], [{'platform': 'linux'}], [dict(self.records()[0], extra=True)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                matrix.coverage(rows)

    def test_nonstring_rejected(self):
        rows = self.records()
        rows[0]['runner'] = ['unexpected', 'labels']
        with self.assertRaises(ValueError):
            matrix.coverage(rows)


if __name__ == '__main__':
    unittest.main()
