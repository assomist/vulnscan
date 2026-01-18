from setuptools import setup, find_packages
setup(
    name="vulnscan",
    version="3.0.0",
    packages=find_packages(),
    install_requires=["requests>=2.28.0", "beautifulsoup4>=4.11.0"],
    entry_points={"console_scripts": ["vulnscan=vulnscan.__main__:main"]},
    python_requires=">=3.10",
)
