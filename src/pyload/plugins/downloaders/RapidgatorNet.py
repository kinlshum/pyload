import json
import re
from datetime import timedelta

import pycurl
from pyload.core.network.http.exceptions import BadHeader
from pyload.core.utils import seconds

from ..anticaptchas.ReCaptcha import ReCaptcha
from ..anticaptchas.SolveMedia import SolveMedia
from ..anticaptchas.Turnstile import Turnstile
from ..base.simple_downloader import SimpleDownloader


"""Rapidgator-only single-attempt policy for pyLoad dev102 / LinuxServer ls268.

Inserted into the stock RapidgatorNet module by build.py. No global monkey
patches: other downloaders retain the stock Browser and HTTPDownload.
"""
import glob
import os
import time

import pycurl
from pyload.core.network.exceptions import Fail, Reconnect, Retry
from pyload.core.network.http.http_download import HTTPDownload
from pyload.core.network.http.exceptions import BadHeader


class _InitialFreeHandoff(Exception):
    """One pre-transfer mode selection, handled inside this plugin."""


class _SingleAttemptDownload(HTTPDownload):
    def download(self, chunks=1, resume=False):
        try:
            # A manual queue reset must not silently truncate an old partial.
            if glob.glob(glob.escape(self.filename) + ".chunk*"):
                raise Fail(
                    "Rapidgator partial files exist; automatic resume/restart is "
                    "disabled. Review and explicitly clean up before retrying."
                )
            # One chunk prevents the stock failed-chunk fallback. Calling the
            # transfer directly avoids HTTPDownload.download's errno-33 retry.
            self._download(1, False)
            return self.name_disposition if self.disposition else None
        finally:
            self.close()


class _SingleAttemptPolicy:
    NO_RETRY_POLICY = "rapidgator-single-attempt-v1"

    def _no_retry(self):
        return self.config.get("disable_retries", True)

    def _no_reconnect(self):
        return self.config.get("disable_reconnect", True) or self._no_retry()

    def init(self):
        super().init()
        self._transfer_attempted = False
        self._free_handoff_used = False

    def _stop(self, reason):
        self.no_fallback = True
        self.fail(
            "Rapidgator automatic retry disabled: {}. "
            "Manual review/cleanup required.".format(reason)
        )

    def retry(self, attempts=5, wait=1, msg="", msgfail="Max retries reached"):
        if not self._no_retry():
            return super().retry(attempts, wait, msg, msgfail)
        self._stop(msg or msgfail)

    def temp_offline(self, msg=""):
        if not self._no_retry():
            return super().temp_offline(msg)
        self._stop(msg or "Temporarily unavailable")

    def restart(self, msg="", premium=True):
        if not self._no_retry():
            return super().restart(msg, premium)
        if (
            not premium
            and self.premium
            and self.config.get("allow_initial_free_handoff", True)
            and not self._transfer_attempted
            and not self._free_handoff_used
        ):
            self._free_handoff_used = True
            self.restart_free = True
            raise _InitialFreeHandoff()
        self._stop(msg or "Restart requested")

    def set_reconnect(self, reconnect):
        if self._no_reconnect():
            reconnect = False
        return super().set_reconnect(reconnect)

    def wait(self, seconds=None, reconnect=None):
        if not self._no_reconnect():
            return super().wait(seconds, reconnect)
        if reconnect:
            self._stop("Reconnect requested")
        return super().wait(seconds, reconnect=False)

    def _process(self, thread):
        if not self._no_retry():
            return super()._process(thread)
        try:
            try:
                return super()._process(thread)
            except _InitialFreeHandoff:
                # No DownloadThread Retry/requeue and at most one mode change.
                return super()._process(thread)
        except (Retry, Reconnect):
            self._stop("Retry/reconnect requested")
        except pycurl.error as exc:
            self._stop("Connection failed (curl {})".format(exc.args[0]))

    def _download(
        self, url, filename, get, post, referrer, cookies, disposition, resume, chunks
    ):
        if not self._no_retry():
            return super()._download(
                url, filename, get, post, referrer, cookies, disposition, resume, chunks
            )
        if self._transfer_attempted:
            self._stop("A transfer was already attempted")
        self._transfer_attempted = True
        self.no_fallback = True
        filename = os.fsdecode(filename)
        req = self.req
        req._size = 0
        transfer = None
        try:
            # Same cookie jar, proxy/TLS options, bandwidth bucket, notification
            # and referer plumbing as stock Browser.http_download.
            transfer = _SingleAttemptDownload(
                url, filename, size=self.pyfile.size, get=get, post=post,
                referer=req.last_effective_url if referrer else None,
                cj=req.cj if cookies else None, bucket=req.bucket,
                options=req.options, status_notify=self._on_notification,
                disposition=disposition,
            )
            req.dl = transfer
            newname = transfer.download()
            req.http.code = transfer.code
            self.log_info(self._("File saved"))
            return newname
        except pycurl.error as exc:
            self._stop("Transfer disconnected (curl {})".format(exc.args[0]))
        except BadHeader as exc:
            req.http.code = exc.code
            self._stop("Transfer returned HTTP {}".format(exc.code))
        except OSError as exc:
            self._stop("Local file error {}".format(exc.errno))
        finally:
            if transfer is not None:
                req._size = transfer.size
            req.dl = None
            self.pyfile.size = req.size
            self.captcha.correct()


class RapidgatorNet(_SingleAttemptPolicy, SimpleDownloader):
    __name__ = "RapidgatorNet"
    __type__ = "downloader"
    __version__ = "0.62"
    __status__ = "testing"

    __pattern__ = r"https?://(?:www\.)?(?:rapidgator\.(?:net|asia|)|rg\.to)/file/(?P<ID>\w+)"
    __config__ = [
        ("disable_retries", "bool", "Disable automatic retries and reconnects", True),
        ("disable_reconnect", "bool", "Disable reconnect", True),
        ("allow_initial_free_handoff", "bool", "Allow initial premium to free handoff", True),
        ("enabled", "bool", "Activated", True),
        ("use_premium", "bool", "Use premium account if available", True),
        ("fallback", "bool", "Fallback to free download if premium fails", False),
        ("chk_filesize", "bool", "Check file size", True),
        ("max_wait", "int", "Reconnect if waiting time is greater than minutes", 0),
    ]

    __description__ = """Rapidgator.net: single attempt; no automatic retries"""
    __license__ = "GPLv3"
    __authors__ = [
        ("zoidberg", "zoidberg@mujmail.cz"),
        ("chrox", None),
        ("stickell", "l.stickell@yahoo.it"),
        ("Walter Purcaro", "vuolter@gmail.com"),
        ("GammaCode", "nitzo2001[AT]yahoo[DOT]com"),
    ]

    COOKIES = [("rapidgator.net", "lang", "en")]

    NAME_PATTERN = r"<title>Download file (?P<N>.*)</title>"
    SIZE_PATTERN = r"File size:\s*<strong>(?P<S>[\d.,]+) (?P<U>[\w^_]+)</strong>"
    OFFLINE_PATTERN = r">(404 File not found|Error 404)"

    JSVARS_PATTERN = r"\s+var\s*(startTimerUrl|getDownloadUrl|captchaUrl|fid|secs)\s*=\s*\'?(.*?)\'?;"

    PREMIUM_ONLY_PATTERN = (
        r"You can download files up to|This file can be downloaded by premium only<"
    )
    DOWNLOAD_LIMIT_ERROR_PATTERN = (
        r"You have reached your (daily|hourly) downloads limit"
    )
    IP_BLOCKED_ERROR_PATTERN = (
        r"You can`t download more than 1 file at a time in free mode\." ""
    )
    WAIT_PATTERN = r"(?:Delay between downloads must be not less than|Try again in).+"

    LINK_FREE_PATTERN = r"return '(https?://\w+.rapidgator.net/.*)';"

    RECAPTCHA_PATTERN = r'"http://api\.recaptcha\.net/challenge\?k=(.*?)"'
    SOLVEMEDIA_PATTERN = r'http://api\.solvemedia\.com/papi/challenge\.script\?k=(.*?)"'

    URL_REPLACEMENTS = [(__pattern__ + '.*', r'https://rapidgator.net/file/\g<ID>')]

    API_URL = "https://rapidgator.net/api/"

    def api_request(self, method, **kwargs):
        try:
            html = self.load(self.API_URL + method,
                             get=kwargs)
            json_data = json.loads(html)
            status = json_data["response_status"]
            message = json_data["response_details"]

        except BadHeader as exc:
            status = exc.code
            message = exc.content

        if status == 200:
            return json_data["response"]

        elif status == 404:
            self.offline()

        elif status == 423:
            self.restart(message, premium=False)

        else:
            if self._no_retry():
                self._stop("API returned HTTP {}".format(status))
            self.account.relogin()
            self.retry(wait=60)

    def setup(self):
        self.resume_download = self.multi_dl = self.premium
        self.chunk_limit = -1 if self.premium else 1
        if self._no_retry():
            self.resume_download = False
            self.chunk_limit = 1

    def handle_premium(self, pyfile):
        json_data = self.api_request(
            "file/info",
                    sid=self.account.get_data("sid"),
            url=pyfile.url
        )

        self.info["md5"] = json_data["hash"]
        pyfile.name = json_data["filename"]
        pyfile.size = json_data["size"]

        json_data = self.api_request(
            "file/download",
                    sid=self.account.get_data("sid"),
            url=pyfile.url
        )
        self.link = json_data["url"]

    def check_errors(self):
        super().check_errors()
        m = re.search(self.DOWNLOAD_LIMIT_ERROR_PATTERN, self.data)
        if m is not None:
            self.log_warning(m.group(0))
            if m.group(1) == "daily":
                wait_time = seconds.to_midnight()
            else:
                wait_time = timedelta(hours=1).total_seconds()

            self.retry(wait=wait_time, msg=m.group(0))

        m = re.search(self.IP_BLOCKED_ERROR_PATTERN, self.data)
        if m is not None:
            msg = self._(
                "You can't download more than one file within a certain time period in free mode"
            )
            self.log_warning(msg)
            self.retry(wait=timedelta(hours=24).total_seconds(), msg=msg)

    def handle_free(self, pyfile):
        jsvars = dict(re.findall(self.JSVARS_PATTERN, self.data))
        self.log_debug(jsvars)

        url = "https://rapidgator.net{}?fid={}".format(
            jsvars.get("startTimerUrl", "/download/AjaxStartTimer"), jsvars["fid"]
        )
        jsvars.update(self.get_json_response(url))

        self.wait(jsvars.get("secs", 180), False)

        url = "https://rapidgator.net{}?sid={}".format(
            jsvars.get("getDownloadUrl", "/download/AjaxGetDownloadLink"), jsvars["sid"]
        )
        jsvars.update(self.get_json_response(url))

        url = "https://rapidgator.net{}".format(
            jsvars.get("captchaUrl", "/download/captcha")
        )
        self.data = self.load(url, referrer=pyfile.url)

        m = re.search(self.LINK_FREE_PATTERN, self.data)
        if m is not None:
            # self.link = m.group(1)
            self.download(m.group(1), referrer=url)

        else:
            captcha = self.handle_captcha()

            if not captcha:
                self.error(self._("Captcha pattern not found"))

            if isinstance(captcha, Turnstile):
                response = captcha.challenge()
                post_params = {"cf-turnstile-response": response}

            elif isinstance(captcha, ReCaptcha):
                response = captcha.challenge()
                post_params = {"g-recaptcha-response": response}

            elif isinstance(captcha, SolveMedia):
                response, challenge = captcha.challenge()
                post_params = {
                    "adcopy_challenge": challenge,
                    "adcopy_response": response,
                }

            post_params["DownloadCaptchaForm[verifyCode]"] = response
            self.data = self.load(url, post=post_params, referrer=url)

            if "The verification code is incorrect" in self.data:
                self.retry_captcha()

            else:
                m = re.search(self.LINK_FREE_PATTERN, self.data)
                if m is not None:
                    # self.link = m.group(1)
                    self.download(m.group(1), referrer=url)

    def handle_captcha(self):
        for klass in (Turnstile, ReCaptcha, SolveMedia):
            captcha = klass(self.pyfile)
            if captcha.detect_key():
                self.captcha = captcha
                return captcha

    def get_json_response(self, url):
        self.req.http.set_header("X-Requested-With", "XMLHttpRequest")

        res = self.load(url, referrer=self.pyfile.url)

        self.req.http.remove_header("X-Requested-With")

        if not res.startswith("{"):
            self.retry()
        self.log_debug(url, res)
        return json.loads(res)
