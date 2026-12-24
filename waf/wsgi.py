import os

from waf.app import app as control_app
from waf.proxy import proxy_app

PROXY_PORT = os.environ.get("WAF_PROXY_PORT", "8000")


def application(environ, start_response):
    chosen = proxy_app if environ["SERVER_PORT"] == PROXY_PORT else control_app
    return chosen(environ, start_response)