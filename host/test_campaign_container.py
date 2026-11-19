"""Offline contracts for campaign container ownership; no Docker invocation."""
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from campaign_container import CampaignContainer


class CampaignContainerTests(unittest.TestCase):
    def test_network_campaign_server_uses_private_network_without_host_port(self):
        lab = SimpleNamespace(server_network='private-net',server_alias='server')
        owner = CampaignContainer(lab)
        command = ['docker','run','--rm','--name','owned','-p','127.0.0.1:4443:4443',
                   'sha256:test','--run-id','first']
        with patch('campaign_container.subprocess.run',
                   return_value=SimpleNamespace(returncode=0,stderr='')) as run:
            owner.command(command,'owned','sha256:test')
        launch = run.call_args.args[0]
        self.assertNotIn('-p',launch)
        self.assertEqual(launch[launch.index('--network')+1],'private-net')
        self.assertEqual(launch[launch.index('--network-alias')+1],'server')

    def test_one_container_two_fresh_servers_and_cleanup(self):
        owner = CampaignContainer()
        def command(name, run):
            return ['docker','run','--rm','--name',name,'-v','/fixtures:/fixtures:ro',
                    'sha256:test','--run-id',run]
        with patch('campaign_container.subprocess.run', return_value=SimpleNamespace(returncode=0,stderr='')) as run:
            first, name = owner.command(command('owned-one','first'),'owned-one','sha256:test')
            second, same = owner.command(command('unused-two','second'),'unused-two','sha256:test')
            self.assertEqual(run.call_count,1)
            self.assertEqual(name,same)
            self.assertEqual(first[:3],['docker','exec','owned-one'])
            self.assertEqual(second[-1],'second')
            changed=command('third','third');changed[6]='/other:/fixtures:ro'
            with self.assertRaises(ValueError):owner.command(changed,'third','sha256:test')
            owner.stop()
            self.assertEqual(run.call_args.args[0],['docker','rm','--force','owned-one'])
