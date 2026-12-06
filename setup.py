from setuptools import setup, find_packages

setup(
    name="chimera-purple-defense",
    version="1.0.0",
    author="Mr. Girish Ramesh Kukreja",
    author_email="kukrejaagirish@gmail.com",
    description="Autonomous Purple Teaming & Adversary Emulation Platform",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    url="https://github.com/kukrejaagirish/chimera-purple-defense",
    packages=find_packages(),
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.9",
    entry_points={
        "console_scripts": [
            "chimera=chimera.cli:main",
        ],
    },
)
