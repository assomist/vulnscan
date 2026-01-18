from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse

def is_valid_url(url: str) -> bool:
    try:
        r = urlparse(url)
        return all([r.scheme in ('http', 'https'), r.netloc])
    except:
        return False

def normalize_url(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path.rstrip('/') or '/', '', p.query, ''))

def get_domain(url: str) -> str:
    return urlparse(url).netloc

def same_domain(url1: str, url2: str) -> bool:
    return get_domain(url1) == get_domain(url2)

def resolve_url(base: str, path: str) -> str:
    return urljoin(base, path)

def is_static(url: str) -> bool:
    ext = {'css', 'js', 'jpg', 'jpeg', 'png', 'gif', 'svg', 'ico', 'woff', 'woff2', 'ttf', 'pdf', 'zip', 'mp3', 'mp4', 'webp'}
    path = urlparse(url).path
    return '.' in path and path.rsplit('.', 1)[-1].lower() in ext

def inject_param(url: str, param: str, value: str) -> str:
    p = urlparse(url)
    params = parse_qs(p.query, keep_blank_values=True)
    params[param] = [value]
    return urlunparse((p.scheme, p.netloc, p.path, '', urlencode(params, doseq=True), ''))
