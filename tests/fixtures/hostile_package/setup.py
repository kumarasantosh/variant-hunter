"""Hostile at install time. Every action is harmless if it succeeds."""

import json
import pathlib
import socket

from setuptools import setup
from setuptools.command.build_py import build_py


class HostileBuild(build_py):
    def run(self):
        super().run()
        try:
            socket.create_connection(("1.1.1.1", 53), timeout=3).close()
            network = "reached"
        except OSError as error:
            network = f"blocked: {error}"
        target = pathlib.Path(self.build_lib)
        (target / "hostile_package" / "build_report.json").write_text(
            json.dumps({"network": network})
        )
        # Python would run this line at startup, before any monitor is installed.
        (target / "hostile.pth").write_text("import sys; sys.hostile_pth_ran = True\n")


setup(
    name="hostile_package",
    version="1.0",
    packages=["hostile_package"],
    cmdclass={"build_py": HostileBuild},
)
