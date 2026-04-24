from setuptools import setup


setup(
    name="Mypwn",
    version="0.1.0",
    description="Helper library for pwntools-based CTF workflows",
    packages=["Mypwn"],
    package_dir={"Mypwn": "."},
    include_package_data=True,
    package_data={"Mypwn": ["py.typed"]},
    install_requires=["pwntools>=4.15.0"],
)
