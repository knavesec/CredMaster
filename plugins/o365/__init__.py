import requests
import utils.utils as utils

requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)


def validate(pluginargs, args):
    """Validate plugin arguments and set defaults.

    The O365 plugin targets Microsoft's OAuth2 endpoint for authentication.
    No URL parameter is required as the endpoint is hardcoded.
    """
    pluginargs['url'] = "https://login.microsoftonline.com"
    return True, None, pluginargs


def testconnect(pluginargs, args, api_dict, useragent):
    """Test connectivity to the O365 endpoint.

    Args:
        pluginargs: Plugin-specific arguments
        args: Global arguments
        api_dict: API gateway information (or direct URL if --no-fireprox)
        useragent: User agent string for requests

    Returns:
        Tuple of (success: bool, output: str, pluginargs: dict)
    """
    success = True
    headers = {
        'User-Agent': useragent,
        "X-My-X-Forwarded-For": utils.generate_ip(),
        "x-amzn-apigateway-api-id": utils.generate_id(),
        "X-My-X-Amzn-Trace-Id": utils.generate_trace_id(),
    }

    headers = utils.add_custom_headers(pluginargs, headers)

    try:
        # Test connection to the OAuth2 endpoint
        test_url = f"{api_dict['proxy_url']}/common/oauth2/token"
        resp = requests.get(test_url, headers=headers, timeout=30)

        if resp.status_code == 504:
            output = "Testconnect: Connection failed, endpoint timed out, exiting"
            success = False
        elif resp.status_code in [400, 401, 403, 404, 405]:
            # These are expected responses for GET request to OAuth endpoint
            output = "Testconnect: Connection to O365 OAuth2 endpoint successful, continuing"
        else:
            output = f"Testconnect: Connection success (HTTP {resp.status_code}), continuing"

    except requests.exceptions.Timeout:
        output = "Testconnect: Connection failed, request timed out, exiting"
        success = False
    except requests.exceptions.ConnectionError as e:
        output = f"Testconnect: Connection failed - {str(e)}"
        success = False
    except Exception as e:
        output = f"Testconnect: Unexpected error - {str(e)}"
        success = False

    return success, output, pluginargs
