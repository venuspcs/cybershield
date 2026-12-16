"""Quarantine: infected files are moved into CyberShield's own folder, made read-only and renamed so
they can't run. They can be restored to where they were, or deleted for good.

1.2.0: files the window can't move itself go to the root helper's own root-only quarantine (q_add); restoring those is
done by id only, to the path and owner the helper itself recorded (the user-writable index.json is never trusted for
anything done as root). Quarantine ids are validated so a crafted id can't reach outside the quarantine folder."""
import hashlib, json, os, re, shutil, stat, time, uuid
from . import host, root
from .paths import data_dir

QID_RE = re.compile(r'^[0-9a-f]{12}$')


def qdir():
    return os.path.join(data_dir(), 'quarantine')


def _index():
    return os.path.join(qdir(), 'index.json')


def items():
    try:
        with open(_index()) as f:
            v = json.load(f)
        return [r for r in v if isinstance(r, dict) and QID_RE.match(str(r.get('id', '')))] if isinstance(v, list) else []
    except Exception:
        return []


def _save(lst):
    tmp = '%s.%d.tmp' % (_index(), os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(lst, f, indent=1)
    os.replace(tmp, _index())


def _sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def _qpath(qid):
    if not QID_RE.match(str(qid or '')):
        raise ValueError('bad quarantine id')
    return os.path.join(qdir(), qid + '.quarantined')


def check_target(path):
    """Only real files are quarantined: never a symlink (moving it would not remove the threat and could be a trick), a
    folder or a device. Returns the absolute path."""
    if not isinstance(path, str) or not path or '\x00' in path or '\n' in path:
        raise ValueError('bad path')
    p = os.path.abspath(path)
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError('%s is not a regular file' % p)
    return p


def _add_root(path, rec):
    if not root.ready():
        raise PermissionError('%s can only be quarantined with admin features on (reopen CyberShield and enter your password).' % path)
    res = root.call('q_add', {'src': path}, timeout=600)
    rec.update(how='moved (admin)', root_id=res['id'], sha256=res.get('sha256', ''), size=res.get('size', -1))
    lst = items(); lst.append(rec); _save(lst)
    return rec


def add(path, signature):
    qid = uuid.uuid4().hex[:12]
    dst = _qpath(qid)
    rec = {'id': qid, 'original': os.path.abspath(str(path)), 'signature': str(signature)[:200], 'size': -1,
           'quarantined': time.strftime('%Y-%m-%d %H:%M:%S'), 'owner': ''}
    try:
        path = check_target(path)
    except FileNotFoundError:
        if host.in_flatpak() and os.path.isabs(str(path)):
            return _add_root(rec['original'], rec)    # outside the sandbox's view (e.g. /opt, /var): the helper checks it itself
        raise
    st = os.lstat(path); rec.update(size=st.st_size, owner='%d:%d' % (st.st_uid, st.st_gid))
    try:
        # same user, no admin: rename (never follows a symlink at dst; dst is a fresh random name in our own folder)
        try:
            os.rename(path, dst)
        except OSError as e:
            if getattr(e, 'errno', 0) != 18:      # EXDEV: other drive -> copy then delete
                raise
            shutil.copy2(path, dst, follow_symlinks=False); os.unlink(path)
        os.chmod(dst, stat.S_IRUSR)
        rec.update(how='moved', sha256=_sha256(dst))
    except PermissionError:
        return _add_root(path, rec)
    lst = items(); lst.append(rec); _save(lst)
    return rec


def restore(qid, overwrite=False):
    lst = items(); rec = next((r for r in lst if r['id'] == qid), None)
    if not rec:
        raise KeyError(qid)
    if rec.get('root_id'):
        root.call('q_restore', {'id': str(rec['root_id']), 'overwrite': bool(overwrite)}, timeout=600)
        _save([r for r in lst if r['id'] != qid])
        return rec
    src = _qpath(qid)
    dst = os.path.abspath(rec['original'])
    if os.path.lexists(dst):
        if not overwrite:
            raise FileExistsError(dst)
        if os.path.islink(dst) or not os.path.isfile(dst):
            raise FileExistsError('%s is in the way and is not a regular file' % dst)
    if rec.get('sha256') and _sha256(src) != rec['sha256']:
        raise ValueError('The quarantined copy changed since it was quarantined; it was not restored.')
    os.makedirs(os.path.dirname(dst) or '.', exist_ok=True)
    os.chmod(src, stat.S_IRUSR | stat.S_IWUSR)
    if os.path.lexists(dst):
        os.unlink(dst)
    try:
        os.rename(src, dst)
    except OSError as e:
        if getattr(e, 'errno', 0) != 18:
            raise
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'wb') as out, open(src, 'rb') as inp:
            shutil.copyfileobj(inp, out)
        os.unlink(src)
    _save([r for r in lst if r['id'] != qid])
    return rec


def delete(qid):
    lst = items()
    rec = next((r for r in lst if r['id'] == qid), None)
    if rec and rec.get('root_id'):
        root.call('q_delete', {'id': str(rec['root_id'])}, timeout=120)
    p = _qpath(qid)
    if os.path.lexists(p):
        if not os.path.islink(p):
            os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
        os.remove(p)
    _save([r for r in lst if r['id'] != qid])
