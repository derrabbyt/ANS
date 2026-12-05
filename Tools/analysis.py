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
import os
import pandas as pd
import matplotlib.pyplot as plt


FEATURES = ['ip.src',
			'ip.dst',
			'ip.proto',
			'ip.len',
			'tcp.srcport',
			'tcp.dstport',
			'udp.srcport',
			'udp.dstport',
			'ip.ttl',
			'ip.frag_offset',
			'ip.tos',
			'ip.id',
			'ip.dsfield',
			'ip.flags'
			]

HELP_TXT = """
Usage: python analysis [srcIP] [dstIP] [feature] [pcap]
List of features: \n\t{}
""".format('\n\t'.join(FEATURES))

def main():

	print('>> Extracting data...')
	os.system("tshark -r {} -Y 'ip.src=={} && ip.dst=={}' -T fields -e ip.src -e ip.dst -e ip.proto -e ip.len -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport -e ip.ttl -e ip.frag_offset -e ip.tos -e ip.id -e ip.dsfield -e ip.flags -E header=y -E separator=, > {}.csv".format(pcap, srcIP, dstIP, pcap))

	data = pd.read_csv('{}.csv'.format(pcap))
	if data.empty:
		print('The filtered connection does not exist in your capture.')
		exit(1)

	print('>> Creating figure...')
	plt.figure(figsize=(16,8))
	plt.grid()
	plt.scatter(data.index,  data[feature])
	plt.plot(data.index,  data[feature], alpha=0.3)
	plt.xlabel('Packet number', fontsize=18)
	plt.ylabel('{} Value'.format(feature), fontsize=18)
	plt.title('The values of {} for each packet in the connection {} -> {}'.format(feature, srcIP, dstIP), fontsize=20)
	plt.savefig('TS_{}:{}_{}'.format(srcIP, dstIP, feature).replace('.', '-'))
	print('>> Figure saved under TS_{}:{}_{}'.format(srcIP, dstIP, feature).replace('.', '-'))
# end def main

if __name__ == '__main__':
	if len(sys.argv) < 2:
		print(HELP_TXT )
		exit(0)

	try:
		srcIP 	= str(sys.argv[1]).replace(' ', '')
		dstIP 	= str(sys.argv[2]).replace(' ', '')
	except:
		print('>> Please provide source and destination IP addrs.')
		exit(1)

	try:
		feature = str(sys.argv[3]).replace(' ', '')
		if feature not in FEATURES:
			print('>> Please use a valid feature! List of available features: {}.'.format(', '.join(FEATURES)))
			exit(1)
	except:
		print('>> Please use a valid feature! List of available features: {}.'.format(', '.join(FEATURES)))
		exit(1)

	try:
		pcap 	= str(sys.argv[4]).replace(' ', '')
		if not os.path.isfile(pcap):
			print('>> Network Traffic Capture file not found.')
			exit(1)
	except:
		print('>> Please provide a Network Traffic Capture.')
		exit(1)

	main()