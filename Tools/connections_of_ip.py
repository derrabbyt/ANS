#!/usr/bin/env python3
# -*- coding: utf-8 -*-

#******************************************************************************
#
# Copyright (C) 2021, Institute of Telecommunications, TU Wien
#
# Network Security Lab <netsec-lab@tuwien.ac.at>
#
#******************************************************************************

import sys
from csv import reader, Sniffer
from os.path import exists
from argparse import ArgumentParser


def showinfo(f_in, source_ip, destination_ip):
    ips = dict()

    with open(f_in, 'r') as f:
        csv = reader(f, delimiter=',', quotechar='"')

        # Make sure that CSV file includes a header.
        if not Sniffer().has_header(f.read(8192)):
            sys.stderr.write("ERROR: CSV file has no header!\n")
            sys.exit(2)
        f.seek(0)
        # Parse header of the input file
        header = next(csv)
        # Find field for source IP
        try:
            source_field = header.index("Source")
        except ValueError:
            sys.stderr.write("ERROR: Cannot find column 'Source' " +
                             "in CSV file! If it is under another name, please rename it to 'Source'\n")
            sys.stderr.write("These are the values that were found: " +
                             "%s\n" % ", ".join(header))
            sys.exit(2)

        # Find field for destination IP
        try:
            dest_field = header.index("Destination")
        except ValueError:
            sys.stderr.write("ERROR: Cannot find column 'Destination' " +
                             "in CSV file! If it is under another name, please rename it to 'Source'\n")
            sys.stderr.write("These are the values that were found: " +
                             "%s\n" % ", ".join(header))
            sys.exit(2)

        # Parse CSV and add values
        pkts = 0
        for row in csv:
            if source_ip:
                if row[source_field] != source_ip:
                    continue
                pkts += 1
                if row[dest_field] not in ips:
                    ips[row[dest_field]] = 1
                else:
                    ips[row[dest_field]] += 1
            if destination_ip:
                if row[dest_field] != destination_ip:
                    continue
                pkts += 1
                if row[source_field] not in ips:
                    ips[row[source_field]] = 1
                else:
                    ips[row[source_field]] += 1

    if len(ips) == 0:
        print("ERROR: IP address does not occur in CSV file!")
        return
    if source_ip:
        print("Getting information for Source : %s" % source_ip)
    elif destination_ip:
        print("Getting information for Destination : %s" % destination_ip)
    print("Number of packets: %d" % pkts)
    print("Number of connecting partners: %d" % len(ips))
    ip = 0
    tmp = 0
    for i in ips.keys():
        if int(ips[i]) > tmp:
            ip = i
            tmp = int(ips[i])
    print("Most connections: %s" % ip)
    print("Number of packets for %s: %d" % (ip, ips[ip]))


def _main():
    # Argument handling
    parser = ArgumentParser(description="Show connection information for an " +
                                        "IP address.",
                            epilog='Example: %s --input ' % sys.argv[0] +
                                   'file.csv --source-ip 192.168.0.1')
    parser.add_argument("--input", type=str, required=True,
                        help="Input CSV file.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--source-ip", type=str, help="Source IP address.")
    group.add_argument("--destination-ip", type=str,
                       help="Destination IP address.")

    args = parser.parse_args()
    if not exists(args.input):
        sys.stderr.write("ERROR: Input file '%s' " % args.input +
                         "does not exist!\n")
        sys.exit(2)

    showinfo(args.input, args.source_ip, args.destination_ip)


if __name__ == '__main__':
    _main()
