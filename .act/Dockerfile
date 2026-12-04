FROM catthehacker/ubuntu:act-24.04@sha256:ff299bad5405fdd19a8246375a7818db4d19d2487b6c91147ec629338aece732

# The compact act image omits CMake, which GitHub's Ubuntu runner provides.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*
