#!/bin/bash

targetSN=CK000000000

while IFS= read -r line || [[ -n "$line" ]]; do
    # Trim leading whitespace
    line="${line#"${line%%[![:space:]]*}"}"
    # Trim trailing whitespace
    line="${line%"${line##*[![:space:]]}"}"

    ./vlok-licence-gen "$line" $targetSN
done < output.txt