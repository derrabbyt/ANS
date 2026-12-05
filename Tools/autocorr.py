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
from copy import copy

from rpy2.robjects.packages import importr
from rpy2.robjects.vectors import DataFrame, FloatVector


def _convert_to_dataframe(x):
    """ Convert Python list of integers to R data frame. """
    tmp = dict()
    y = copy(x)
    y = [_f for _f in y if _f]
    tmp['y'] = FloatVector(y)
    return DataFrame(tmp)


def autocorrelation(f_in, field, source_ip, source_port, destination_ip,
                    destination_port):
    values = []

    with open(f_in, 'r') as f:
        csv = reader(f, delimiter=',', quotechar='"')

        # Make sure that CSV file includes a header.
        if not Sniffer().has_header(f.read(8192)):
            sys.stderr.write("ERROR: CSV file has no header!\n")
            sys.exit(2)
        f.seek(0)

        # Parse header of the input file
        header = next(csv)
        try:
            feat_field = header.index(field)
        except ValueError:
            sys.stderr.write("ERROR: Cannot find column '%s' " % str(field) +
                             "in CSV file!\n")
            sys.stderr.write("These are the values that were found: " +
                             "%s\n" % ", ".join(header))
            sys.exit(2)

        # Find field for source IP
        if source_ip:
            try:
                source_field = header.index("Source")
            except ValueError:
                sys.stderr.write("ERROR: Cannot find column 'Source' " +
                                 "in CSV file!\n")
                sys.stderr.write("These are the values that were found: " +
                                 "%s\n" % ", ".join(header))
                sys.exit(2)

        # Find field for source port
        if source_port:
            try:
                source_p_field = header.index("Source port")
            except ValueError:
                sys.stderr.write("ERROR: Cannot find column 'Source port' " +
                                 "in CSV file!\n")
                sys.stderr.write("These are the values that were found: " +
                                 "%s\n" % ", ".join(header))
                sys.exit(2)

        # Find field for destination port
        if destination_port:
            try:
                dest_p_field = header.index("Destination port")
            except ValueError:
                sys.stderr.write("ERROR: Cannot find column " +
                                 "'Destination port' in CSV file!\n")
                sys.stderr.write("These are the values that were found: " +
                                 "%s\n" % ", ".join(header))
                sys.exit(2)

        # Find field for destination IP
        if destination_ip:
            try:
                dest_field = header.index("Destination")
            except ValueError:
                sys.stderr.write("ERROR: Cannot find column 'Destination' " +
                                 "in CSV file!\n")
                sys.stderr.write("These are the values that were found: " +
                                 "%s\n" % ", ".join(header))
                sys.exit(2)

        # Parse CSV and add values
        for row in csv:
            if source_ip:
                if row[source_field] != source_ip:
                    continue
            if source_port:
                if row[source_p_field] != source_port:
                    continue
            if destination_ip:
                if row[dest_field] != destination_ip:
                    continue
            if destination_port:
                if row[dest_p_field] != destination_port:
                    continue
            if not row[feat_field]:
                continue
            val = None
            try:
                val = float(row[feat_field])
            except ValueError:
                sys.stderr.write('ERROR: value "%s" is neither an integer nor a float!\n' % str(row[feat_field]))
                sys.exit(2)
            print(val)
            values.append(val)

    if len(values) == 0:
        print("ERROR: No values match your filtering criteria.")
        return
    
    if len(set(values)) == 1:
        print("All values are identical (perfect self-correlation).")
        return

    r_stats = importr('stats')
    acf = r_stats.acf(_convert_to_dataframe(values), plot=False)
    autocorr = acf[0]
    lag = acf[3]

    autocorr_sum = 0
    index = 0
    for i in lag:
        # ignore autocorrelation 0
        if index == 0:
            index += 1
            continue
        # we want only absolute values
        autocorr_sum += abs(autocorr[index])
        index += 1
    # make sure we do not try to divide by zero
    if len(lag) <= 1:
        print("None")
    else:
        print(autocorr_sum / (len(lag) - 1))


def _main():
    # Argument handling
    parser = ArgumentParser(description="Calculate sum of autocorrelation.",
                            epilog='Example: %s --input ' % sys.argv[0] +
                                    'file.csv --field TTL ' +
                                    '--source-ip \\ "192.168.0.1" ' +
                                    '--destination-port 80')
    parser.add_argument("--input", type=str, required=True,
                        help="Input CSV file.")
    parser.add_argument("--field", type=str, required=True,
                        help="Field for which autocorrelation is calculated.")
    parser.add_argument("--source-ip", type=str, required=False,
                        help="Restrict to a specific source IP address.")
    parser.add_argument("--destination-ip", type=str, required=False,
                        help="Restrict to a specific destination IP address.")
    parser.add_argument("--source-port", type=str, required=False,
                        help="Restrict to a specific source port.")
    parser.add_argument("--destination-port", type=str, required=False,
                        help="Restrict to a specific destination port.")

    args = parser.parse_args()
    if not exists(args.input):
        sys.stderr.write("ERROR: Input file '%s' " % args.input +
                         "does not exist!\n")
        sys.exit(2)

    autocorrelation(args.input, args.field, args.source_ip, args.source_port,
                    args.destination_ip, args.destination_port)


if __name__ == '__main__':
    _main()
