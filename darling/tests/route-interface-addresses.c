#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>

// Use a known address from the fixture, not a count from the same API.
int main(int argc, char **argv) {
  struct in6_addr address, mask;
  if (argc != 4 || inet_pton(AF_INET6, argv[2], &address) != 1 ||
      inet_pton(AF_INET6, argv[3], &mask) != 1)
    return 2;
  struct ifaddrs *list = NULL;
  if (getifaddrs(&list) == -1)
    return 3;
  unsigned matches = 0;
  for (const struct ifaddrs *it = list; it; it = it->ifa_next) {
    if (!it->ifa_name || strcmp(it->ifa_name, argv[1]) || !it->ifa_addr ||
        it->ifa_addr->sa_family != AF_INET6)
      continue;
    const struct sockaddr_in6 *ip = (const void *)it->ifa_addr;
    const struct sockaddr_in6 *netmask = (const void *)it->ifa_netmask;
    if (!IN6_ARE_ADDR_EQUAL(&ip->sin6_addr, &address))
      continue;
    if (!(it->ifa_flags & IFF_UP) || !netmask ||
        netmask->sin6_family != AF_INET6 ||
        !IN6_ARE_ADDR_EQUAL(&netmask->sin6_addr, &mask)) {
      freeifaddrs(list);
      return 4;
    }
    matches++;
  }
  freeifaddrs(list);
  return matches == 1 ? 0 : 1;
}
