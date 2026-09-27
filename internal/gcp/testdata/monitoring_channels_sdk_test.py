# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""Offline SDK channel inventory tests. Fake HTTP; no credentials or network."""
import contextlib
import importlib.util
import json
import io
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = sys.argv.pop(1)
sys.path[:0] = [ROOT + "/lib/third_party", ROOT + "/lib"]
import httplib2
from googlecloudsdk.api_lib.util import apis
from googlecloudsdk.core.credentials import creds_context_managers
from googlecloudsdk.generated_clients.apis.monitoring.v3 import monitoring_v3_client

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parent.parent / "monitoring_channels.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
TARGET = dict(account="operator@example.invalid", project="example-project", projectNumber="123456789012")
CHANNEL = dict(name="projects/example-project/notificationChannels/101", type="email", enabled=True,
               labels=dict(email_address="alerts@example.invalid"))

class HTTP:
    def __init__(self, pages):
        self.pages, self.calls = pages, []
    def request(self, uri, method="GET", body=None, headers=None, **kwargs):
        self.calls.append((uri, method, body))
        page = self.pages[len(self.calls)-1]
        status = page if isinstance(page, int) else 200
        payload = dict(error=dict(code=status, message="PRIVATE_PROVIDER_ERROR")) if isinstance(page, int) else page
        return httplib2.Response(dict(status=str(status), **{"content-type":"application/json"})), json.dumps(payload).encode()

class MonitoringChannelsSDKTest(unittest.TestCase):
    def observe(self, pages, fails=False):
        http = HTTP(pages)
        client = monitoring_v3_client.MonitoringV3(get_credentials=False, http=http)
        with mock.patch.object(apis,"GetClientInstance",return_value=client) as get, mock.patch.object(
            creds_context_managers,"CredentialProvidersManager",return_value=contextlib.nullcontext()):
            if fails:
                with self.assertRaises(Exception):
                    bridge.observe(ROOT,TARGET)
                result = None
            else:
                result = json.loads(bridge.observe(ROOT,TARGET))
            get.assert_called_once_with("monitoring","v3",http_timeout_sec=20,skip_activation_prompt=True)
        self.assertEqual(client.num_retries,0)
        for uri, method, body in http.calls:
            self.assertEqual(method,"GET")
            self.assertEqual(body, "")
            self.assertEqual(uri.split("?")[0],"https://monitoring.googleapis.com/v3/projects/example-project/notificationChannels")
        return result,http.calls

    def test_empty_page_with_token_is_not_absence(self):
        result,calls = self.observe([dict(nextPageToken="next"),dict(notificationChannels=[CHANNEL])])
        self.assertEqual(result["channels"],[CHANNEL])
        from urllib.parse import parse_qs,urlsplit
        self.assertEqual(parse_qs(urlsplit(calls[1][0]).query)["pageToken"],["next"])
        self.assertEqual(parse_qs(urlsplit(calls[0][0]).query)["pageSize"],["100"])

    def test_empty_inventory_and_unsupported_secret_labels(self):
        result,_=self.observe([{}]);self.assertEqual(result["channels"],[])
        result,_=self.observe([dict(notificationChannels=[dict(CHANNEL,type="webhook_basicauth",labels=dict(password="PRIVATE_TOKEN"))])])
        self.assertNotIn("PRIVATE_TOKEN",json.dumps(result))
        self.assertNotIn("labels",result["channels"][0])

    def test_duplicate_alias_and_foreign_scope_fail(self):
        for other in (dict(CHANNEL,name="projects/123456789012/notificationChannels/101"),
                      dict(CHANNEL,name="projects/other-project/notificationChannels/102")):
            self.observe([dict(notificationChannels=[CHANNEL],nextPageToken="next"),dict(notificationChannels=[other])],True)

    def test_token_cycle_and_page_limit_fail(self):
        self.observe([dict(nextPageToken="repeat"),dict(nextPageToken="repeat")],True)
        self.observe([dict(nextPageToken=str(i)) for i in range(100)],True)

    def test_main_hides_provider_errors_and_partial_inventory(self):
        http = HTTP([dict(notificationChannels=[CHANNEL],nextPageToken="next"),403])
        client = monitoring_v3_client.MonitoringV3(get_credentials=False,http=http)
        stdout,stderr=io.StringIO(),io.StringIO()
        with mock.patch.object(apis,"GetClientInstance",return_value=client), mock.patch.object(
            creds_context_managers,"CredentialProvidersManager",return_value=contextlib.nullcontext()), mock.patch.object(
            sys,"argv",["bridge",ROOT,json.dumps(TARGET)]), contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as outcome:
                bridge.main()
            self.assertEqual(outcome.exception.code,1)
        self.assertEqual(stdout.getvalue(),"")
        self.assertNotIn("PRIVATE_PROVIDER_ERROR",stderr.getvalue())
        self.assertNotIn("alerts@example.invalid",stderr.getvalue())
        self.assertEqual(len(http.calls),2)

    def test_error_after_page_never_retries(self):
        for status in (403,429,500,503):
            _,calls=self.observe([dict(notificationChannels=[CHANNEL],nextPageToken="next"),status],True)
            self.assertEqual(len(calls),2)

if __name__ == "__main__":
    unittest.main()
