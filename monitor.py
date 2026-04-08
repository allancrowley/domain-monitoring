import logging
import ssl
import socket
import certifi
import requests
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

logging.basicConfig(level=logging.DEBUG, format='[%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)


def check_liveness(domain):
    """Check if domain returns HTTP 200, trying HTTPS then HTTP."""
    for scheme in ['https', 'http']:
        try:
            response = requests.get(
                f'{scheme}://{domain}',
                timeout=10,
                allow_redirects=True,
                headers={'User-Agent': 'DomainMonitor/1.0'}
            )
            if response.status_code == 200:
                return 'Live'
            # Don't break on non-200 — try the next scheme
            logger.debug('%s %s returned %s, trying next scheme', scheme, domain, response.status_code)
        except requests.RequestException as e:
            logger.debug('%s %s failed: %s', scheme, domain, e)
    return 'Down'


def check_ssl(domain):
    """Retrieve SSL certificate expiration date and issuer."""
    conn = None
    try:
        context = ssl.create_default_context(cafile=certifi.where())
        # Wrap the socket first, then connect — avoids the nested-context-manager
        # double-close issue where ssock.__exit__ closes the raw socket and then
        # the outer with-block tries to close it again, raising OSError silently.
        conn = context.wrap_socket(
            socket.socket(socket.AF_INET),
            server_hostname=domain
        )
        conn.settimeout(10)
        conn.connect((domain, 443))
        cert = conn.getpeercert()

        if not cert:
            logger.debug('check_ssl %s: getpeercert() returned empty/None', domain)
            return 'N/A', 'N/A'

        not_after = cert.get('notAfter', '')
        expiration = 'N/A'
        if not_after:
            try:
                exp_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                expiration = exp_date.strftime('%Y-%m-%d')
            except ValueError:
                # Collapse any extra whitespace (e.g. double-space before single-digit day)
                not_after_norm = ' '.join(not_after.split())
                exp_date = datetime.strptime(not_after_norm, '%b %d %H:%M:%S %Y %Z')
                expiration = exp_date.strftime('%Y-%m-%d')

        issuer = 'Unknown'
        for rdn in cert.get('issuer', ()):
            for key, value in rdn:
                if key == 'organizationName':
                    issuer = value
                    break
            if issuer != 'Unknown':
                break
        if issuer == 'Unknown':
            for rdn in cert.get('issuer', ()):
                for key, value in rdn:
                    if key == 'commonName':
                        issuer = value
                        break
                if issuer != 'Unknown':
                    break

        logger.debug('check_ssl %s: expiration=%s issuer=%s', domain, expiration, issuer)
        return expiration, issuer

    except ssl.SSLCertVerificationError as e:
        logger.debug('check_ssl %s: cert verification failed: %s', domain, e)
        return 'SSL Verify Error', 'N/A'
    except ssl.SSLError as e:
        logger.debug('check_ssl %s: SSL error: %s', domain, e)
        return 'SSL Error', 'N/A'
    except (socket.timeout, TimeoutError):
        logger.debug('check_ssl %s: timeout', domain)
        return 'Timeout', 'N/A'
    except ConnectionRefusedError:
        logger.debug('check_ssl %s: port 443 refused', domain)
        return 'No HTTPS', 'N/A'
    except socket.gaierror as e:
        logger.debug('check_ssl %s: DNS error: %s', domain, e)
        return 'DNS Error', 'N/A'
    except Exception as e:
        logger.exception('check_ssl %s: unexpected error', domain)
        return 'N/A', 'N/A'
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass


def check_domain(entry):
    """Perform liveness and SSL checks for a single domain entry."""
    domain = entry['domain']
    status = check_liveness(domain)
    ssl_expiration, ssl_issuer = check_ssl(domain)
    return {
        'domain': domain,
        'status': status,
        'ssl_expiration': ssl_expiration,
        'ssl_issuer': ssl_issuer,
        'last_checked': datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')
    }


def scan_domains(domain_entries, max_workers=20):
    """Concurrently scan multiple domains using ThreadPoolExecutor."""
    if not domain_entries:
        return []

    workers = min(max_workers, len(domain_entries))
    results = {}

    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_domain = {
            executor.submit(check_domain, entry): entry['domain']
            for entry in domain_entries
        }
        for future in as_completed(future_to_domain):
            domain = future_to_domain[future]
            try:
                results[domain] = future.result()
            except Exception:
                results[domain] = {
                    'domain': domain,
                    'status': 'Error',
                    'ssl_expiration': 'N/A',
                    'ssl_issuer': 'N/A',
                    'last_checked': datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')
                }

    return [results.get(entry['domain'], entry) for entry in domain_entries]
