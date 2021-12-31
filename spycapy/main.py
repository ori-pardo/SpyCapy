from network_entity.Spoofer import Spoofer


def main():
    spoofer = Spoofer(output_file=r"C:\temp\test.pcap")
    spoofer.add_target("10.0.0.2")
    spoofer.study_network(30)
    print(spoofer.sniff_filter)
    spoofer.run(300)
    print("finished")


if __name__ == '__main__':
    main()
