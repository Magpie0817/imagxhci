#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gitsync.py —— 通过 GitHub API 推送本地提交（github.com 被墙时用）

原理：git 的 commit sha 是内容寻址的。只要把 blob / tree / commit 按同样的
内容、同样的作者与时间戳通过 API 重建，得到的 sha 和本地完全一致，
因此推送后本地与远端不会分叉。

用法：
    python gitsync.py            # 推送当前分支到 origin
    python gitsync.py --dry      # 只打印将要做什么
"""

import base64
import io
import json
import subprocess
import sys

REPO = "Magpie0817/imagxhci"
BRANCH = "master"
GH = r"C:\Program Files\GitHub CLI\gh.exe"


def sh(*args, **kw):
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", **kw)
    if r.returncode != 0:
        raise RuntimeError("%s 失败: %s" % (" ".join(args), r.stderr.strip()))
    return r.stdout


def gh_api(path, method="GET", body=None, jq=None):
    cmd = [GH, "api", path, "-X", method]
    if jq:
        cmd += ["--jq", jq]
    if body is not None:
        cmd += ["--input", "-"]
    r = subprocess.run(cmd, input=(json.dumps(body) if body else None),
                       capture_output=True, text=True, encoding="utf-8")
    if r.returncode != 0:
        raise RuntimeError("gh api %s 失败: %s" % (path, r.stderr.strip()))
    return r.stdout


def parse_commit(sha):
    """从 git cat-file 读出消息/作者/提交者，用于 API 精确重建"""
    raw = sh("git", "cat-file", "-p", sha)
    head, _, msg = raw.partition("\n\n")
    info = {"message": msg}
    for line in head.split("\n"):
        if line.startswith("tree "):
            info["tree"] = line[5:]
        elif line.startswith("parent "):
            info.setdefault("parents", []).append(line[7:])
        elif line.startswith("author "):
            info["author"] = line[7:]
        elif line.startswith("committer "):
            info["committer"] = line[10:]
    return info


def person(s):
    """"Name <mail> 1733760000 +0800" -> {name, email, date}"""
    left = s[:s.rindex(">") + 1]
    name, mail = left.split(" <")
    mail = mail.rstrip(">")
    ts, tz = s[s.rindex(">") + 2:].split()
    import datetime
    tz_min = (1 if tz[0] == "+" else -1) * (int(tz[1:3]) * 60 + int(tz[3:5]))
    dt = datetime.datetime.fromtimestamp(int(ts), datetime.timezone(
        datetime.timedelta(minutes=tz_min)))
    return {"name": name, "email": mail, "date": dt.isoformat()}


def tree_map(sha):
    """ls-tree -r -> {path: (mode, sha)}"""
    out = {}
    for line in sh("git", "ls-tree", "-r", sha).splitlines():
        meta, path = line.split("\t", 1)
        mode, typ, obj = meta.split()
        out[path] = (mode, obj)
    return out


def remote_tree_map(sha):
    out = {}
    txt = gh_api("repos/%s/git/trees/%s?recursive=1" % (REPO, sha))
    for e in json.loads(txt).get("tree", []):
        m = e["mode"]
        out[e["path"]] = (m if isinstance(m, str) else oct(m)[2:], e["sha"])
    return out


def upload_blobs(local, remote, dry):
    uploaded = {}
    for path, (mode, obj) in local.items():
        if remote.get(path, (None, None))[1] == obj:
            uploaded[path] = (mode, obj)
            continue
        data = subprocess.run(["git", "cat-file", "blob", obj],
                              capture_output=True).stdout
        if dry:
            print("  [dry] blob %s (%d 字节)" % (path, len(data)))
        else:
            res = gh_api("repos/%s/git/blobs" % REPO, "POST",
                         {"content": base64.b64encode(data).decode(), "encoding": "base64"})
            got = json.loads(res)["sha"]
            if got != obj:
                print("  ⚠ blob sha 不一致: %s 本地=%s 远端=%s" % (path, obj, got))
            uploaded[path] = (mode, obj)
    return uploaded


def build_trees(paths, dry):
    """自底向上建 tree。paths: {path: (mode, sha)}；返回根 tree sha"""
    files = {}
    alldirs = set([""])
    for path, (mode, obj) in paths.items():
        d, _, name = path.rpartition("/")
        files.setdefault(d, []).append((name, mode, obj))
        # 记录所有祖先目录
        parts = d.split("/") if d else []
        for i in range(len(parts) + 1):
            alldirs.add("/".join(parts[:i]))

    built = {}
    order = sorted([d for d in alldirs if d != ""], key=lambda x: (-x.count("/"), x))
    order.append("")

    for d in order:
        entries = []
        for name, mode, obj in files.get(d, []):
            entries.append({"path": name, "mode": mode, "type": "blob", "sha": obj})
        # 把已建好的直接子目录挂进来
        for child, sha in built.items():
            cd, _, cname = child.rpartition("/")
            if cd == d:
                entries.append({"path": cname, "mode": "040000",
                                "type": "tree", "sha": sha})
        if dry:
            print("  [dry] tree %-10s %d 项" % (d or "/", len(entries)))
            built[d] = "dry"
        else:
            res = gh_api("repos/%s/git/trees" % REPO, "POST", {"tree": entries})
            built[d] = json.loads(res)["sha"]
    return built.get("", "dry")


def main():
    dry = "--dry" in sys.argv

    if "--from" in sys.argv:
        remote_head = sys.argv[sys.argv.index("--from") + 1]
    else:
        ref = json.loads(gh_api("repos/%s/git/ref/heads/%s" % (REPO, BRANCH)))
        remote_head = ref["object"]["sha"]

    local_head = sh("git", "rev-parse", "HEAD").strip()
    print("本地 HEAD   = %s" % local_head)
    print("远端 HEAD   = %s" % remote_head)
    if local_head == remote_head:
        print("已经一致，无需推送")
        return

    r = subprocess.run(["git", "merge-base", "--is-ancestor", remote_head, local_head])
    if r.returncode != 0:
        print("远端不在本地历史里，无法用这种方式推送（需要 fetch）")
        sys.exit(1)

    commits = sh("git", "rev-list", "--reverse", "%s..%s" % (remote_head, local_head)).split()
    print("待推送 %d 个提交" % len(commits))

    remote_trees = remote_tree_map(remote_head)
    for c in commits:
        info = parse_commit(c)
        print("\n提交 %s  %s" % (c[:8], info["message"].splitlines()[0][:60]))
        local = tree_map(c + "^{tree}")
        blobs = upload_blobs(local, remote_trees, dry)
        root = build_trees(blobs, dry)
        if dry:
            continue
        body = {
            "message": info["message"],
            "tree": root,
            "parents": info.get("parents", []),
            "author": person(info["author"]),
            "committer": person(info["committer"]),
        }
        res = gh_api("repos/%s/git/commits" % REPO, "POST", body)
        got = json.loads(res)["sha"]
        print("  远端提交 = %s  %s" % (got[:8], "与本地一致 ✓" if got == c else "与本地不同（内容一致）"))
        gh_api("repos/%s/git/refs/heads/%s" % (REPO, BRANCH), "PATCH", {"sha": got, "force": True})
        remote_trees = local

    print("\n推送完成")


if __name__ == "__main__":
    main()
