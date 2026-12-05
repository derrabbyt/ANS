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
from csv import reader, Sniffer, writer, QUOTE_MINIMAL
from os.path import exists
from argparse import ArgumentParser


def principal_symbols(f_in, feat, sortby, output):
    pkts = dict()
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
            sort_field = header.index(sortby)
        except ValueError:
            sys.stderr.write("ERROR: Cannot find column '%s' in " % sortby +
                             "CSV file!\n")
            sys.exit(2)
        try:
            feat_field = header.index(feat)
        except ValueError:
            sys.stderr.write("ERROR: Cannot find column '%s' " % str(feat) +
                             "in CSV file!\n")
            sys.stderr.write("These are the values that were found: " +
                             "%s\n" % ", ".join(header))
            sys.exit(2)

        # Parse input file and build datastructure
        for row in csv:
            if row[sort_field] not in pkts:
                pkts[row[sort_field]] = dict()
            if row[feat_field] not in pkts[row[sort_field]]:
                pkts[row[sort_field]][row[feat_field]] = 1
            else:
                pkts[row[sort_field]][row[feat_field]] += 1

    # Calculate multimodality estimation and write to output
    csvfile = open(output, 'w')
    csvwriter = writer(csvfile, delimiter=',', quotechar='"',
                       quoting=QUOTE_MINIMAL)
    csvwriter.writerow([sortby, 'Number of packets',
                        'Number of states', 'Principal symbols'])

    for src in pkts.keys():
        tmp_max = [pkts[src][feat] for feat in pkts[src].keys()]
        tmp_sum = [pow(x, 2) for x in tmp_max]
        multimod = float(sum(tmp_sum)) / pow(max(tmp_max), 2)
        csvwriter.writerow([src, sum(tmp_max), len(pkts[src]), multimod])
    csvfile.close()


def _main():
    # Argument handling
    parser = ArgumentParser(description="Estimate principal symbols.",
                            epilog='Example: %s --input ' % sys.argv[0] +
                                    'csv_file.csv --feature "Time to live" ' +
                                    '--sort-by \\ "Source" --output test.csv')
    parser.add_argument("--input", type=str, required=True,
                        help="Input CSV file.")
    parser.add_argument("--output", type=str, required=True,
                        help="Output CSV file.")
    parser.add_argument("--feature", type=str, required=True,
                        help="Feature to aggregate.")
    parser.add_argument("--sort-by", type=str, default='Source',
                        choices=['Source', 'Destination'], required=False,
                        help="Sort by source or destination IP address.")
    args = parser.parse_args()
    if not exists(args.input):
        sys.stderr.write("ERROR: Input file '%s' " % args.input +
                         "does not exist!\n")
        sys.exit(2)
    if exists(args.output):
        sys.stderr.write("ERROR: Output file '%s' " % args.output +
                         "already exists!\n")
        sys.exit(2)
    principal_symbols(args.input, args.feature, args.sort_by, args.output)


if __name__ == '__main__':
    _main()
