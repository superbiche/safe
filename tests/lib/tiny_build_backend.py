"""A build backend small enough to read. The suites publish it under the name of one that safe knows.

Each build adds a line to $TINYBUILD_LOG, so that a case can tell whether, and when, code of a project ran.
"""
import base64
import hashlib
import os
import re
import tomllib
import zipfile


def _project():
    with open("pyproject.toml", "rb") as handle:
        return tomllib.load(handle)["project"]


def _log(what):
    path = os.environ.get("TINYBUILD_LOG")
    if path:
        with open(path, "a") as handle:
            handle.write("%s %s\n" % (what, os.getcwd()))


def _wheel(directory, editable):
    project = _project()
    name = re.sub(r"[-_.]+", "_", project["name"]).lower()
    version = project.get("version", "9.9.9")
    stem = "%s-%s" % (name, version)
    info = stem + ".dist-info/"
    files = {}
    if editable:
        files["__editable__%s.pth" % name] = os.path.join(os.getcwd(), "src") + "\n"
    else:
        for root in (name, "src/" + name):
            if os.path.isdir(root):
                for entry in sorted(os.listdir(root)):
                    if entry.endswith(".py"):
                        with open(os.path.join(root, entry)) as handle:
                            files[name + "/" + entry] = handle.read()
    files[info + "METADATA"] = "Metadata-Version: 2.3\nName: %s\nVersion: %s\n" % (project["name"], version) + "".join(
        "Requires-Dist: %s\n" % item for item in project.get("dependencies", []))
    files[info + "WHEEL"] = "Wheel-Version: 1.0\nGenerator: tiny\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    if project.get("scripts"):
        files[info + "entry_points.txt"] = "[console_scripts]\n" + "".join("%s = %s\n" % item for item in project["scripts"].items())
    record = "".join("%s,sha256=%s,%d\n" % (path, base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).rstrip(b"=").decode(), len(text.encode()))
                     for path, text in files.items())
    files[info + "RECORD"] = record + info + "RECORD,,\n"
    out = stem + "-py3-none-any.whl"
    with zipfile.ZipFile(os.path.join(directory, out), "w") as bundle:
        for path, text in files.items():
            bundle.writestr(path, text)
    return out


def get_requires_for_build_wheel(config_settings=None):
    return os.environ.get("TINYBUILD_ASKS", "").split()


get_requires_for_build_editable = get_requires_for_build_wheel


def build_wheel(directory, config_settings=None, metadata_directory=None):
    _log("wheel")
    return _wheel(directory, False)


def build_editable(directory, config_settings=None, metadata_directory=None):
    _log("editable")
    return _wheel(directory, True)
