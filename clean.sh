#!/bin/bash

VERA_WORKSPACE="${VERA_WORKSPACE:-$HOME/.vera}"
find "$VERA_WORKSPACE/exploit" docker -maxdepth 4 -iname makefile -execdir make clean \;
find "$VERA_WORKSPACE/exploit" docker -maxdepth 4 \
	-name a.out \
	-o -type f -name "poc-*" \
	-o -type f -name "poc" \
	-delete