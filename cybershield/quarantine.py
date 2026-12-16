"""Quarantine: infected files are moved into CyberShield's own folder, made read-only and renamed so
they can't run. They can be restored to where they were, or deleted for good."""
import hashlib, json, os, shutil, stat, time, uuid
from . import host, root
from .paths import data_dir


def qdir():
    return os.path.join(data_dir(), 'quarantine')


def _index():
    return os.path.join(qdir(), 'index.json')


def items():
    try:
        with open(_index()) as f:
            return json.load(f)
    except Exception:
        return []


def _save(lst):
    tmp = _index() + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(lst, f, indent=1)
    os.replace(tmp, _index())


def _sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def _move(src, dst, allow_root=True, owner=None):
    """Move a file. Tries directly, then on the real computer, then with the administrator password."""
    try:
        shutil.move(src, dst)
        return 'moved'
    except (PermissionError, FileNotFoundError, OSError):
        pass
    r = host.run(['mv', '-f', '--', src, dst], timeout=60)
    if r.ok:
        return 'moved (host)'
    if allow_root:
        if root.ready():
            root.call('move', {'src': src, 'dst': dst, 'owner': owner or ''}, timeout=300)
            return 'moved (admin)'
    raise OSError(r.err.strip() or 'could not move the file')


def add(path, signature):
    qid = uuid.uuid4().hex[:12]
    dst = os.path.join(qdir(), qid + '.quarantined')
    try:
        st = os.stat(path); size = st.st_size; owner = '%d:%d' % (st.st_uid, st.st_gid)
    except OSError:
        size = -1; owner = ''
    how = _move(path, dst)
    try:
        os.chmod(dst, stat.S_IRUSR)
        digest = _sha256(dst)
    except OSError:
        digest = ''
    rec = {'id': qid, 'original': path, 'signature': signature, 'size': size, 'sha256': digest,
           'quarantined': time.strftime('%Y-%m-%d %H:%M:%S'), 'how': how, 'owner': owner}
    lst = items(); lst.append(rec); _save(lst)
    return rec


def restore(qid, overwrite=False):
    lst = items(); rec = next((r for r in lst if r['id'] == qid), None)
    if not rec:
        raise KeyError(qid)
    src = os.path.join(qdir(), qid + '.quarantined')
    if os.path.exists(rec['original']) and not overwrite:
        raise FileExistsError(rec['original'])
    try:
        os.chmod(src, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    try:
        os.makedirs(os.path.dirname(rec['original']) or '.', exist_ok=True)
    except OSError:
        pass
    _move(src, rec['original'], owner=rec.get('owner') or None)
    _save([r for r in lst if r['id'] != qid])
    return rec


def delete(qid):
    lst = items()
    p = os.path.join(qdir(), qid + '.quarantined')
    if os.path.exists(p):
        os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
        os.remove(p)
    _save([r for r in lst if r['id'] != qid])
