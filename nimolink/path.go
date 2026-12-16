package main

import "net"

// udpResolves: does hostport resolve here (engine.InitialEndpoint asks)?
func udpResolves(hostport string) bool {
	_, err := net.ResolveUDPAddr("udp", hostport)
	return err == nil
}
