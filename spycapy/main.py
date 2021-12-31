from argparse import ArgumentParser

from network_entity.Spoofer import Spoofer


def parse_args():
    parser = ArgumentParser(prog="Spycapy")
    parser.add_argument("-st", "--study-time", default=120, help="Time to study and learn the network.")
    parser.add_argument("-t", "--timeout", default=300, help="Spoof and sniff timeout.")
    parser.add_argument("-o", "--output-file", default="capture.pcap",
                        help="Output pcap file to write captured packets to.")
    parser.add_argument("targets", nargs="+", help="Spoofing targets.")
    return parser.parse_args()


def main():
    args = parse_args()
    spoofer = Spoofer(output_file=args.output_file,
                      study_time=int(args.study_time))
    for target in args.targets:
        spoofer.add_target(target)
    spoofer.run(int(args.timeout) or None)


if __name__ == '__main__':
    main()
