from network_entity.Spoofer import Spoofer


def main():
    spoofer = Spoofer()
    spoofer.fill_arp_cache()
    spoofer.add_target("10.0.0.2")
    print(spoofer.sniff_bpf)


if __name__ == '__main__':
    main()
