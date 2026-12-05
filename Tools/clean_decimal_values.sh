#!/bin/sh
#******************************************************************************
#
# Copyright (C) 2021, Institute of Telecommunications, TU Wien
#
# Network Security Lab <netsec-lab@tuwien.ac.at>
#
#******************************************************************************


if [ "${#}" -ne 1 ]; then
  echo "Usage: ${0} <inputfile>"
  exit 2
fi

sed -e 's/"0x[a-fA-F0-9]\{4\} (\([0-9]\+\))"/"\1"/' ${1}


