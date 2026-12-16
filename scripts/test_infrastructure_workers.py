"""Disposable container, WSL and Bluetooth protocol checks."""
import json
import plistlib
import unittest
import test_app_records as fixtures


class Infrastructure(unittest.TestCase):
    setUp = fixtures.Records.setUp
    check_worker = fixtures.Records.check_worker

    def test_docker(self):
        name = 'config.v2.json'
        (self.root/name).write_text(json.dumps(dict(ID='demo',Created='2025-01-01T01:02:03Z',
            State=dict(StartedAt='2025-01-01T01:04:00Z',FinishedAt='0001-01-01T00:00:00Z'),
            MountPoints={'/data':dict(Source='/example')})))
        rows = self.check_worker('docker-artifacts',name)
        self.assertEqual([r['type'] for r in rows],['docker.container','docker.container','docker.mount'])
        self.assertEqual(rows[-1]['attributes']['host_path'],'/example')
        (self.root/'demo-json.log').write_text('bad\n{"log":"fixture","stream":"stdout"}\n')
        row, = self.check_worker('docker-artifacts','demo-json.log')
        self.assertEqual(row['provenance']['line'],2)

    def test_wsl(self):
        (self.root/'.wslconfig').write_text('[wsl2]\nmemory=4GB\n')
        row, = self.check_worker('wsl-artifacts','.wslconfig')
        self.assertEqual(row['attributes']['value'],'4GB')
        disk = self.root/'ext4.vhdx'
        disk.write_bytes(b'vhdxfile')
        row, = self.check_worker('wsl-artifacts',disk)
        self.assertTrue(row['attributes']['candidate'])
        disk.write_bytes(b'not-vhdx')
        self.assertFalse(self.check_worker('wsl-artifacts',disk,partial=True))

    def test_bluetooth(self):
        info = self.root/'var/lib/bluetooth/00:00:00:00:00:00/ab:bc:cc:dd:ee:ff/info'
        info.parent.mkdir(parents=True)
        info.write_text('[General]\nName=Demo\n[LinkKey]\nKey=ignored\n')
        blue, = self.check_worker('bluetooth-history',info)
        self.assertNotIn('ignored',str(blue))
        path = self.root/'com.apple.Bluetooth.plist'
        path.write_bytes(plistlib.dumps({'DeviceCache':{'ab-bc-cc-dd-ee-ff':{'Name':'Demo'}}}))
        apple, = self.check_worker('bluetooth-history',path)
        self.assertEqual(apple['attributes']['address'],blue['attributes']['address'])


if __name__ == '__main__':
    unittest.main()
