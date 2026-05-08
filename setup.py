from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py


class build_py(_build_py):
    def run(self):
        super().run()
        # The repository root is the package dir, so clean stale build cache.
        stale_setup = Path(self.build_lib, "Mypwn", "setup.py")
        if stale_setup.exists():
            stale_setup.unlink()


setup(
    name="Mypwn",
    version="0.1.0",
    description="Helper library for pwntools-based CTF workflows",
    packages=["Mypwn"],
    package_dir={"Mypwn": "."},
    python_requires=">=3.10",
    package_data={"Mypwn": ["py.typed", "kernelpwn.h"]},
    exclude_package_data={"Mypwn": ["setup.py"]},
    cmdclass={"build_py": build_py},
    install_requires=["pwntools>=4.15.0"],
)
