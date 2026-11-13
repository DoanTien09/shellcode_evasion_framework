from setuptools import setup, find_packages

setup(
    name="shellcode-evasion-framework",
    version="1.0.0",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "click>=8.1.7",
        "rich>=13.7.0",
        # Các thư viện khác đã có trong requirements.txt
    ],
    entry_points={
        "console_scripts": [
            "sef=src.pipeline.cli:main",
        ],
    },
)