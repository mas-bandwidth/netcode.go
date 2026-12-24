package netcode

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func randomUint64() uint64 {
	var b [8]byte
	RandomBytes(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

func randomUserData() []byte {
	userData := make([]byte, UserDataBytes)
	RandomBytes(userData)
	return userData
}

// newLossySimulator returns a network simulator with the adverse conditions
// used by the client/server tests in the C implementation.
func newLossySimulator() *NetworkSimulator {
	simulator := NewNetworkSimulator()
	simulator.LatencyMilliseconds = 250
	simulator.JitterMilliseconds = 250
	simulator.PacketLossPercent = 5
	simulator.DuplicatePacketPercent = 10
	return simulator
}

func TestClientCreateDualRequiresOverrideCallbacks(t *testing.T) {
	send := func(to *Address, packetData []byte) {}
	receive := func() (packetData []byte, from Address, ok bool) { return nil, Address{}, false }

	cases := []*ClientConfig{
		{OverrideSendAndReceive: true},
		{OverrideSendAndReceive: true, ReceivePacketOverride: receive},
		{OverrideSendAndReceive: true, SendPacketOverride: send},
	}

	for _, c := range cases {
		client, err := NewClientDual("0.0.0.0:0", "[::]:0", c, 0.0)
		check(t, client == nil)
		check(t, errors.Is(err, ErrClientOverrideCallbacksRequired))
	}

	// both callbacks supplied creates successfully

	client, err := NewClientDual("0.0.0.0:0", "[::]:0", &ClientConfig{
		OverrideSendAndReceive: true,
		SendPacketOverride:     send,
		ReceivePacketOverride:  receive,
	}, 0.0)
	check(t, err == nil)
	check(t, client != nil)
	client.Close()
}

func TestServerCreateDualRequiresOverrideCallbacks(t *testing.T) {
	send := func(to *Address, packetData []byte) {}
	receive := func() (packetData []byte, from Address, ok bool) { return nil, Address{}, false }

	cases := []*ServerConfig{
		{OverrideSendAndReceive: true},
		{OverrideSendAndReceive: true, ReceivePacketOverride: receive},
		{OverrideSendAndReceive: true, SendPacketOverride: send},
	}

	for _, c := range cases {
		server, err := NewServerDual("127.0.0.1:0", "[::1]:0", c, 0.0)
		check(t, server == nil)
		check(t, errors.Is(err, ErrServerOverrideCallbacksRequired))
	}

	// both callbacks supplied creates successfully

	server, err := NewServerDual("127.0.0.1:0", "[::1]:0", &ServerConfig{
		OverrideSendAndReceive: true,
		SendPacketOverride:     send,
		ReceivePacketOverride:  receive,
	}, 0.0)
	check(t, err == nil)
	check(t, server != nil)
	server.Close()
}

func generateTestConnectToken(t *testing.T, serverAddress string, expireSeconds int, timeoutSeconds int, clientID uint64) []byte {
	t.Helper()
	connectToken, err := GenerateConnectToken([]string{serverAddress}, []string{serverAddress},
		expireSeconds, timeoutSeconds, clientID, testProtocolID, testPrivateKey[:], randomUserData())
	check(t, err == nil)
	return connectToken
}

// startServerOneSecondEarlier starts the server as if one second ago, so a connect
// token issued now with the full maximum lifetime expires after the server's start
// floor. A token issued in the same second the server starts is refused.
func startServerOneSecondEarlier(server *Server, maxClients int) {
	previousNowUnix := nowUnix
	startTimestamp := previousNowUnix() - 1
	nowUnix = func() uint64 { return startTimestamp }
	server.Start(maxClients)
	nowUnix = previousNowUnix
}

// pumpUntilConnected runs the standard connect loop: update the simulator,
// client and server until the client either connects or fails.
func pumpUntilConnected(simulator *NetworkSimulator, client *Client, server *Server, currentTime *float64, deltaTime float64) {
	for {
		simulator.Update(*currentTime)

		client.Update(*currentTime)

		server.Update(*currentTime)

		if client.State() <= ClientStateDisconnected {
			break
		}

		if client.State() == ClientStateConnected {
			break
		}

		*currentTime += deltaTime
	}
}

func TestClientServerConnect(t *testing.T) {
	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	serverNumPacketsReceived := 0
	clientNumPacketsReceived := 0

	packetData := make([]byte, MaxPacketSize)
	for i := range packetData {
		packetData[i] = uint8(i)
	}

	for {
		simulator.Update(currentTime)

		client.Update(currentTime)

		server.Update(currentTime)

		client.SendPacket(packetData)

		server.SendPacket(0, packetData)

		for {
			packet, _ := client.ReceivePacket()
			if packet == nil {
				break
			}
			check(t, len(packet) == MaxPacketSize)
			check(t, bytes.Equal(packet, packetData))
			clientNumPacketsReceived++
		}

		for {
			packet, _ := server.ReceivePacket(0)
			if packet == nil {
				break
			}
			check(t, len(packet) == MaxPacketSize)
			check(t, bytes.Equal(packet, packetData))
			serverNumPacketsReceived++
		}

		if clientNumPacketsReceived >= 10 && serverNumPacketsReceived >= 10 {
			if server.ClientConnected(0) {
				server.DisconnectClient(0)
			}
		}

		if client.State() <= ClientStateDisconnected {
			break
		}

		currentTime += deltaTime
	}

	check(t, clientNumPacketsReceived >= 10 && serverNumPacketsReceived >= 10)
}

func clientServerSocketConnectTo(t *testing.T, clientAddress, clientAddress2, serverAddress, serverAddress2, connectAddress string) {
	t.Helper()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	client, err := NewClientDual(clientAddress, clientAddress2, nil, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID: testProtocolID,
		PrivateKey: testPrivateKey,
	}

	server, err := NewServerDual(serverAddress, serverAddress2, serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, connectAddress, testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	for {
		client.Update(currentTime)

		server.Update(currentTime)

		if client.State() <= ClientStateDisconnected {
			break
		}

		if client.State() == ClientStateConnected {
			break
		}

		// this test runs over real sockets while advancing virtual time, so it must yield
		// real time each iteration or the virtual timeouts can expire before the OS delivers
		// a single loopback packet

		time.Sleep(10 * time.Millisecond)

		currentTime += deltaTime
	}

	check(t, client.State() == ClientStateConnected)
	check(t, server.NumConnectedClients() == 1)
}

func clientServerSocketConnect(t *testing.T, clientAddress, clientAddress2, serverAddress, serverAddress2 string) {
	t.Helper()
	clientServerSocketConnectTo(t, clientAddress, clientAddress2, serverAddress, serverAddress2, serverAddress)
}

func TestClientServerIPv4SocketConnect(t *testing.T) {
	requireFunctional(t)
	clientServerSocketConnect(t, "0.0.0.0:50000", "", "127.0.0.1:40000", "")
	clientServerSocketConnect(t, "0.0.0.0:50000", "", "127.0.0.1:40000", "[::1]:40000")
	clientServerSocketConnect(t, "0.0.0.0:50000", "[::]:50000", "127.0.0.1:40000", "")
	clientServerSocketConnect(t, "0.0.0.0:50000", "[::]:50000", "127.0.0.1:40000", "[::1]:40000")
}

func TestClientServerIPv6SocketConnect(t *testing.T) {
	requireFunctional(t)
	clientServerSocketConnect(t, "[::]:50000", "", "[::1]:40000", "")
	clientServerSocketConnect(t, "[::]:50000", "", "[::1]:40000", "127.0.0.1:40000")
	clientServerSocketConnect(t, "0.0.0.0:50000", "[::]:50000", "[::1]:40000", "")
	clientServerSocketConnect(t, "0.0.0.0:50000", "[::]:50000", "[::1]:40000", "127.0.0.1:40000")
}

func TestClientServerDualSocketConnect(t *testing.T) {
	requireFunctional(t)
	// dual stack client connects to dual stack server over ipv4

	clientServerSocketConnect(t, "0.0.0.0:50000", "[::]:50000", "127.0.0.1:40000", "[::1]:40000")

	// dual stack client connects to dual stack server over ipv6

	clientServerSocketConnect(t, "0.0.0.0:50000", "[::]:50000", "[::1]:40000", "127.0.0.1:40000")

	// dual stack client connects to the second address of a dual stack server (ipv6, then ipv4)

	clientServerSocketConnectTo(t, "0.0.0.0:50000", "[::]:50000", "127.0.0.1:40000", "[::1]:40000", "[::1]:40000")

	clientServerSocketConnectTo(t, "0.0.0.0:50000", "[::]:50000", "[::1]:40000", "127.0.0.1:40000", "127.0.0.1:40000")
}

func TestClientServerKeepAlive(t *testing.T) {
	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	// connect client to server

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	// pump the client and server long enough that they would timeout without keep alive packets

	numIterations := int(1.25*testTimeoutSeconds/deltaTime) + 1

	for i := 0; i < numIterations; i++ {
		simulator.Update(currentTime)

		client.Update(currentTime)

		server.Update(currentTime)

		if client.State() <= ClientStateDisconnected {
			break
		}

		currentTime += deltaTime
	}

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)
}

func TestClientServerMultipleClients(t *testing.T) {
	maxClients := []int{2, 32, 5}

	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	for i := 0; i < len(maxClients); i++ {
		// start the server with max # of clients for this iteration

		startServerOneSecondEarlier(server, maxClients[i])

		// create # of client objects for this iteration and connect to server

		clients := make([]*Client, maxClients[i])

		for j := 0; j < maxClients[i]; j++ {
			clientConfig := &ClientConfig{NetworkSimulator: simulator}

			clients[j], err = NewClient(fmt.Sprintf("[::]:%d", 50000+j), clientConfig, currentTime)
			check(t, err == nil)

			connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

			clients[j].Connect(connectToken)
		}

		// make sure all clients can connect

		for {
			simulator.Update(currentTime)

			for j := 0; j < maxClients[i]; j++ {
				clients[j].Update(currentTime)
			}

			server.Update(currentTime)

			numConnectedClients := 0

			for j := 0; j < maxClients[i]; j++ {
				if clients[j].State() <= ClientStateDisconnected {
					break
				}

				if clients[j].State() == ClientStateConnected {
					numConnectedClients++
				}
			}

			if numConnectedClients == maxClients[i] {
				break
			}

			currentTime += deltaTime
		}

		check(t, server.NumConnectedClients() == maxClients[i])

		for j := 0; j < maxClients[i]; j++ {
			check(t, clients[j].State() == ClientStateConnected)
			check(t, server.ClientConnected(j))
		}

		// make sure all clients can exchange packets with the server

		serverNumPacketsReceived := make([]int, maxClients[i])
		clientNumPacketsReceived := make([]int, maxClients[i])

		packetData := make([]byte, MaxPacketSize)
		for j := range packetData {
			packetData[j] = uint8(j)
		}

		for {
			simulator.Update(currentTime)

			for j := 0; j < maxClients[i]; j++ {
				clients[j].Update(currentTime)
			}

			server.Update(currentTime)

			for j := 0; j < maxClients[i]; j++ {
				clients[j].SendPacket(packetData)
			}

			for j := 0; j < maxClients[i]; j++ {
				server.SendPacket(j, packetData)
			}

			for j := 0; j < maxClients[i]; j++ {
				for {
					packet, _ := clients[j].ReceivePacket()
					if packet == nil {
						break
					}
					check(t, len(packet) == MaxPacketSize)
					check(t, bytes.Equal(packet, packetData))
					clientNumPacketsReceived[j]++
				}
			}

			for j := 0; j < maxClients[i]; j++ {
				for {
					packet, _ := server.ReceivePacket(j)
					if packet == nil {
						break
					}
					check(t, len(packet) == MaxPacketSize)
					check(t, bytes.Equal(packet, packetData))
					serverNumPacketsReceived[j]++
				}
			}

			numClientsReady := 0

			for j := 0; j < maxClients[i]; j++ {
				if clientNumPacketsReceived[j] >= 1 && serverNumPacketsReceived[j] >= 1 {
					numClientsReady++
				}
			}

			if numClientsReady == maxClients[i] {
				break
			}

			for j := 0; j < maxClients[i]; j++ {
				if clients[j].State() <= ClientStateDisconnected {
					break
				}
			}

			currentTime += deltaTime
		}

		numClientsReady := 0

		for j := 0; j < maxClients[i]; j++ {
			if clientNumPacketsReceived[j] >= 1 && serverNumPacketsReceived[j] >= 1 {
				numClientsReady++
			}
		}

		check(t, numClientsReady == maxClients[i])

		simulator.Reset()

		for j := 0; j < maxClients[i]; j++ {
			clients[j].Close()
		}

		server.Stop()
	}
}

func TestClientServerMultipleServers(t *testing.T) {
	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	// the first two server addresses are unreachable. the client works through them
	// and connects to the third.

	serverAddresses := []string{"10.10.10.10:1000", "100.100.100.100:50000", "[::1]:40000"}

	connectToken, err := GenerateConnectToken(serverAddresses, serverAddresses,
		60, testTimeoutSeconds, randomUint64(), testProtocolID, testPrivateKey[:], randomUserData())
	check(t, err == nil)

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	serverNumPacketsReceived := 0
	clientNumPacketsReceived := 0

	packetData := make([]byte, MaxPacketSize)
	for i := range packetData {
		packetData[i] = uint8(i)
	}

	for {
		simulator.Update(currentTime)

		client.Update(currentTime)

		server.Update(currentTime)

		client.SendPacket(packetData)

		server.SendPacket(0, packetData)

		for {
			packet, _ := client.ReceivePacket()
			if packet == nil {
				break
			}
			check(t, len(packet) == MaxPacketSize)
			check(t, bytes.Equal(packet, packetData))
			clientNumPacketsReceived++
		}

		for {
			packet, _ := server.ReceivePacket(0)
			if packet == nil {
				break
			}
			check(t, len(packet) == MaxPacketSize)
			check(t, bytes.Equal(packet, packetData))
			serverNumPacketsReceived++
		}

		if clientNumPacketsReceived >= 10 && serverNumPacketsReceived >= 10 {
			if server.ClientConnected(0) {
				server.DisconnectClient(0)
			}
		}

		if client.State() <= ClientStateDisconnected {
			break
		}

		currentTime += deltaTime
	}

	check(t, clientNumPacketsReceived >= 10 && serverNumPacketsReceived >= 10)
}

func TestClientConnectTokenExpiredMultipleServers(t *testing.T) {
	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverAddresses := []string{"10.10.10.10:1000", "100.100.100.100:50000"}

	connectToken, err := GenerateConnectToken(serverAddresses, serverAddresses,
		testConnectTokenExpiry, testTimeoutSeconds, randomUint64(), testProtocolID, testPrivateKey[:], randomUserData())
	check(t, err == nil)

	client.Connect(connectToken)

	for client.State() > ClientStateDisconnected {
		simulator.Update(currentTime)
		client.Update(currentTime)
		currentTime += deltaTime
	}

	check(t, client.State() == ClientStateConnectTokenExpired)
}

func TestClientErrorConnectTokenExpired(t *testing.T) {
	simulator := newLossySimulator()

	currentTime := 0.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	connectToken := generateTestConnectToken(t, "[::1]:40000", 0, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	client.Update(currentTime)

	check(t, client.State() == ClientStateConnectTokenExpired)
}

func TestClientErrorInvalidConnectToken(t *testing.T) {
	simulator := newLossySimulator()

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, 0.0)
	check(t, err == nil)
	defer client.Close()

	connectToken := make([]byte, ConnectTokenBytes)
	RandomBytes(connectToken)

	client.Connect(connectToken)

	check(t, client.State() == ClientStateInvalidConnectToken)
}

func TestClientServerAddressFamilySelection(t *testing.T) {
	const clientTime = 1000.0
	const createTimestamp = uint64(clientTime)
	const expireTimestamp = createTimestamp + uint64(testConnectTokenExpiry)

	newSingleFamilyClient := func(ipv4, ipv6 bool) *Client {
		client, err := NewClient("127.0.0.1:50000", &ClientConfig{
			OverrideSendAndReceive: true,
			SendPacketOverride:     func(to *Address, packetData []byte) {},
			ReceivePacketOverride:  func() (packetData []byte, from Address, ok bool) { return nil, Address{}, false },
		}, clientTime)
		check(t, err == nil)
		client.config.OverrideSendAndReceive = false
		if ipv4 {
			client.socketHolder.ipv4 = &socket{}
		}
		if ipv6 {
			client.socketHolder.ipv6 = &socket{}
		}
		return client
	}

	newConnectToken := func(serverAddresses []string, timeoutSeconds int) []byte {
		addresses := make([]Address, len(serverAddresses))
		for i, serverAddress := range serverAddresses {
			address, err := ParseAddress(serverAddress)
			check(t, err == nil)
			addresses[i] = address
		}

		tokenPrivate := generateConnectTokenPrivate(randomUint64(), int32(timeoutSeconds), addresses, nil)
		var privateData [connectTokenPrivateBytes]byte
		tokenPrivate.write(privateData[:])

		var nonce [connectTokenNonceBytes]byte
		check(t, encryptConnectTokenPrivate(privateData[:], testProtocolID, expireTimestamp, nonce[:], testPrivateKey[:]) == nil)

		token := connectToken{
			protocolID:         testProtocolID,
			createTimestamp:    createTimestamp,
			expireTimestamp:    expireTimestamp,
			nonce:              nonce,
			privateData:        privateData,
			timeoutSeconds:     int32(timeoutSeconds),
			numServerAddresses: len(addresses),
			clientToServerKey:  tokenPrivate.clientToServerKey,
			serverToClientKey:  tokenPrivate.serverToClientKey,
		}
		copy(token.serverAddresses[:], addresses)

		buffer := make([]byte, ConnectTokenBytes)
		token.write(buffer)
		return buffer
	}

	{
		client := newSingleFamilyClient(true, false)
		token := newConnectToken([]string{"[::1]:40000"}, testTimeoutSeconds)

		client.Connect(token)
		check(t, client.State() == ClientStateInvalidConnectToken)
	}

	{
		client := newSingleFamilyClient(false, true)
		token := newConnectToken([]string{"127.0.0.1:40000"}, testTimeoutSeconds)

		client.Connect(token)
		check(t, client.State() == ClientStateInvalidConnectToken)
	}

	{
		client := newSingleFamilyClient(true, false)
		token := newConnectToken([]string{"[::1]:40000", "127.0.0.1:40001"}, testTimeoutSeconds)

		client.Connect(token)
		check(t, client.State() == ClientStateSendingConnectionRequest)
		check(t, client.serverAddressIndex == 1)
		check(t, client.serverAddress.String() == "127.0.0.1:40001")
	}

	{
		client := newSingleFamilyClient(true, false)
		token := newConnectToken([]string{"127.0.0.1:40000", "[::1]:40001", "127.0.0.1:40002", "[::1]:40003"}, 1)

		client.Connect(token)
		check(t, client.State() == ClientStateSendingConnectionRequest)
		check(t, client.serverAddressIndex == 0)
		check(t, client.serverAddress.String() == "127.0.0.1:40000")

		check(t, client.connectToNextServer())
		check(t, client.State() == ClientStateSendingConnectionRequest)
		check(t, client.serverAddressIndex == 2)
		check(t, client.serverAddress.String() == "127.0.0.1:40002")

		check(t, !client.connectToNextServer())
	}
}

func TestClientErrorConnectionTimedOut(t *testing.T) {
	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	// connect a client to the server

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	// now disable updating the server and verify that the client times out

	for {
		simulator.Update(currentTime)

		client.Update(currentTime)

		if client.State() <= ClientStateDisconnected {
			break
		}

		currentTime += deltaTime
	}

	check(t, client.State() == ClientStateConnectionTimedOut)
}

func TestClientErrorConnectionResponseTimeout(t *testing.T) {
	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	server.flags = serverFlagIgnoreConnectionResponsePackets

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnectionResponseTimedOut)
}

func TestClientErrorConnectionRequestTimeout(t *testing.T) {
	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 60.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	server.flags = serverFlagIgnoreConnectionRequestPackets

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnectionRequestTimedOut)
}

func TestClientErrorConnectionDenied(t *testing.T) {
	simulator := newLossySimulator()

	// start a server and connect one client

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	// now attempt to connect a second client. the connection should be denied.

	client2, err := NewClient("[::]:50001", clientConfig, currentTime)
	check(t, err == nil)
	defer client2.Close()

	connectToken2 := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client2.Connect(connectToken2)

	for {
		simulator.Update(currentTime)

		client.Update(currentTime)

		client2.Update(currentTime)

		server.Update(currentTime)

		if client.State() <= ClientStateDisconnected {
			break
		}

		if client2.State() <= ClientStateDisconnected {
			break
		}

		currentTime += deltaTime
	}

	check(t, client.State() == ClientStateConnected)
	check(t, client2.State() == ClientStateConnectionDenied)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)
}

func TestClientSideDisconnect(t *testing.T) {
	simulator := NewNetworkSimulator()

	// start a server and connect one client

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	// disconnect client side and verify that the server sees that client disconnect cleanly, rather than timing out.

	client.Disconnect()

	for i := 0; i < 10; i++ {
		simulator.Update(currentTime)

		client.Update(currentTime)

		server.Update(currentTime)

		if !server.ClientConnected(0) {
			break
		}

		currentTime += deltaTime
	}

	check(t, !server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 0)
	check(t, server.ClientDisconnectReason(0) == DisconnectReasonClientDisconnect)
}

func TestServerSideDisconnect(t *testing.T) {
	simulator := NewNetworkSimulator()

	// start a server and connect one client

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	// disconnect server side and verify that the client disconnects cleanly, rather than timing out.

	server.DisconnectClient(0)

	for i := 0; i < 10; i++ {
		simulator.Update(currentTime)

		client.Update(currentTime)

		server.Update(currentTime)

		if client.State() == ClientStateDisconnected {
			break
		}

		currentTime += deltaTime
	}

	check(t, client.State() == ClientStateDisconnected)
	check(t, !server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 0)
	check(t, server.ClientDisconnectReason(0) == DisconnectReasonServerDisconnect)
}

func TestServerSideDisconnectWithMoreServerAddresses(t *testing.T) {
	simulator := NewNetworkSimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	// a connected client that the server disconnects goes to disconnected, and does
	// not move on to the next server address in its connect token

	var transitions [][2]int
	clientConfig := &ClientConfig{
		NetworkSimulator: simulator,
		StateChangeCallback: func(previousState int, currentState int) {
			transitions = append(transitions, [2]int{previousState, currentState})
		},
	}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	serverAddresses := []string{"[::1]:40000", "[::1]:40001"}

	connectToken, err := GenerateConnectToken(serverAddresses, serverAddresses,
		testConnectTokenExpiry, testTimeoutSeconds, randomUint64(), testProtocolID, testPrivateKey[:], randomUserData())
	check(t, err == nil)

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)

	transitions = nil

	server.DisconnectClient(0)

	for i := 0; i < 10; i++ {
		simulator.Update(currentTime)

		client.Update(currentTime)

		server.Update(currentTime)

		currentTime += deltaTime
	}

	check(t, client.State() == ClientStateDisconnected)
	if len(transitions) != 1 || transitions[0] != [2]int{ClientStateConnected, ClientStateDisconnected} {
		t.Fatalf("expected one transition from connected to disconnected, got %v", transitions)
	}
}

func TestDisconnectCallbackCanStopServer(t *testing.T) {
	simulator := NewNetworkSimulator()

	currentTime := 1000.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	var server *Server
	callbackCalls := 0

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
		ConnectDisconnectCallback: func(clientIndex int, connected bool) {
			if connected {
				return
			}
			callbackCalls++
			if callbackCalls == 1 {
				server.Stop()
			}
		},
	}

	server, err = NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	server.DisconnectClient(0)

	check(t, callbackCalls == 1)
	check(t, !server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 0)
	check(t, !server.Running())
}

func TestDisconnectCallbackCanDisconnectClient(t *testing.T) {
	simulator := NewNetworkSimulator()

	currentTime := 1000.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	var server *Server
	callbackCalls := 0

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
		ConnectDisconnectCallback: func(clientIndex int, connected bool) {
			if connected {
				return
			}
			callbackCalls++
			if callbackCalls == 1 {
				server.DisconnectClient(clientIndex)
			}
		},
	}

	server, err = NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	server.DisconnectClient(0)

	check(t, callbackCalls == 1)
	check(t, !server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 0)
	check(t, server.Running())
}

func TestDisconnectCallbackCanDisconnectAllClients(t *testing.T) {
	simulator := NewNetworkSimulator()

	currentTime := 1000.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	clients := make([]*Client, 2)
	for i := range clients {
		client, err := NewClient(fmt.Sprintf("[::]:%d", 50000+i), clientConfig, currentTime)
		check(t, err == nil)
		clients[i] = client
		defer client.Close()
	}

	var server *Server
	callbackCalls := 0

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
		ConnectDisconnectCallback: func(clientIndex int, connected bool) {
			if connected {
				return
			}
			callbackCalls++
			if callbackCalls == 1 {
				server.DisconnectAllClients()
			}
		},
	}

	var err error
	server, err = NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, len(clients))

	for i := range clients {
		connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())
		clients[i].Connect(connectToken)
	}

	for i := 0; i < 1000; i++ {
		simulator.Update(currentTime)

		for _, client := range clients {
			client.Update(currentTime)
		}

		server.Update(currentTime)

		if clients[0].State() == ClientStateConnected && clients[1].State() == ClientStateConnected && server.NumConnectedClients() == len(clients) {
			break
		}

		currentTime += deltaTime
	}

	for i := range clients {
		check(t, clients[i].State() == ClientStateConnected)
		check(t, server.ClientConnected(i))
	}
	check(t, server.NumConnectedClients() == len(clients))

	server.DisconnectClient(0)

	check(t, callbackCalls == len(clients))
	for i := range clients {
		check(t, !server.ClientConnected(i))
	}
	check(t, server.NumConnectedClients() == 0)
	check(t, server.Running())
}

func TestDisconnectCallbackCanStopServerWithMultipleClients(t *testing.T) {
	simulator := NewNetworkSimulator()

	currentTime := 1000.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	clients := make([]*Client, 3)
	for i := range clients {
		client, err := NewClient(fmt.Sprintf("[::]:%d", 50000+i), clientConfig, currentTime)
		check(t, err == nil)
		clients[i] = client
		defer client.Close()
	}

	var server *Server
	callbackCalls := 0

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
		ConnectDisconnectCallback: func(clientIndex int, connected bool) {
			if connected {
				return
			}
			callbackCalls++
			if callbackCalls == 1 {
				server.Stop()
			}
		},
	}

	var err error
	server, err = NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, len(clients))

	for i := range clients {
		connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())
		clients[i].Connect(connectToken)
	}

	for i := 0; i < 1000; i++ {
		simulator.Update(currentTime)

		for _, client := range clients {
			client.Update(currentTime)
		}

		server.Update(currentTime)

		allConnected := true
		for _, client := range clients {
			if client.State() != ClientStateConnected {
				allConnected = false
			}
		}
		if allConnected && server.NumConnectedClients() == len(clients) {
			break
		}

		currentTime += deltaTime
	}

	for i := range clients {
		check(t, clients[i].State() == ClientStateConnected)
		check(t, server.ClientConnected(i))
	}
	check(t, server.NumConnectedClients() == len(clients))

	server.DisconnectClient(0)

	check(t, callbackCalls == len(clients))
	for i := range clients {
		check(t, !server.ClientConnected(i))
	}
	check(t, server.NumConnectedClients() == 0)
	check(t, !server.Running())
}

func TestServerClientDisconnectReason(t *testing.T) {
	simulator := NewNetworkSimulator()

	// start a server and connect one client

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	// no disconnect has happened yet, so the client slot reason is none

	check(t, server.ClientDisconnectReason(0) == DisconnectReasonNone)

	clientID := randomUint64()

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, clientID)

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, server.ClientConnected(0))
	check(t, server.ClientDisconnectReason(0) == DisconnectReasonNone)

	// stop updating the client so it goes silent. the server should time it out
	// and record that as the disconnect reason, distinct from a clean disconnect

	for i := 0; i < 200; i++ {
		simulator.Update(currentTime)

		server.Update(currentTime)

		if !server.ClientConnected(0) {
			break
		}

		currentTime += deltaTime
	}

	check(t, !server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 0)
	check(t, server.ClientDisconnectReason(0) == DisconnectReasonTimedOut)

	// reconnect. a new client connecting to the slot clears the reason back to none

	client.Disconnect()

	// catch the client's internal clock up to the current time before reconnecting, since it
	// was deliberately not updated above. otherwise the first update after connect sees the
	// whole timeout leg as elapsed time and immediately times out the connection request.
	client.Update(currentTime)

	simulator.Reset()

	connectToken = generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, clientID)

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, server.ClientConnected(0))
	check(t, server.ClientDisconnectReason(0) == DisconnectReasonNone)
}

func TestClientReconnect(t *testing.T) {
	simulator := newLossySimulator()

	// start a server and connect one client

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	clientID := randomUint64()

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, clientID)

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	// disconnect client on the server-side and wait until client sees the disconnect

	simulator.Reset()

	server.DisconnectClient(0)

	for {
		simulator.Update(currentTime)

		client.Update(currentTime)

		server.Update(currentTime)

		if client.State() <= ClientStateDisconnected {
			break
		}

		currentTime += deltaTime
	}

	check(t, client.State() == ClientStateDisconnected)
	check(t, !server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 0)

	// now reconnect the client and verify they connect

	simulator.Reset()

	connectToken = generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, clientID)

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)
}

func TestDisableTimeout(t *testing.T) {
	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	clientConfig := &ClientConfig{NetworkSimulator: simulator}

	client, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	// negative timeout disables the timeout entirely (dev only)

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, -1, randomUint64())

	client.Connect(connectToken)

	pumpUntilConnected(simulator, client, server, &currentTime, deltaTime)

	check(t, client.State() == ClientStateConnected)
	check(t, client.Index() == 0)
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	serverNumPacketsReceived := 0
	clientNumPacketsReceived := 0

	packetData := make([]byte, MaxPacketSize)
	for i := range packetData {
		packetData[i] = uint8(i)
	}

	for {
		simulator.Update(currentTime)

		client.Update(currentTime)

		server.Update(currentTime)

		client.SendPacket(packetData)

		server.SendPacket(0, packetData)

		for {
			packet, _ := client.ReceivePacket()
			if packet == nil {
				break
			}
			check(t, len(packet) == MaxPacketSize)
			check(t, bytes.Equal(packet, packetData))
			clientNumPacketsReceived++
		}

		for {
			packet, _ := server.ReceivePacket(0)
			if packet == nil {
				break
			}
			check(t, len(packet) == MaxPacketSize)
			check(t, bytes.Equal(packet, packetData))
			serverNumPacketsReceived++
		}

		if clientNumPacketsReceived >= 10 && serverNumPacketsReceived >= 10 {
			if server.ClientConnected(0) {
				server.DisconnectClient(0)
			}
		}

		if client.State() <= ClientStateDisconnected {
			break
		}

		currentTime += 1000.0 // normally this would timeout the client
	}

	check(t, clientNumPacketsReceived >= 10 && serverNumPacketsReceived >= 10)
}

func TestLoopbackStateChangeCallback(t *testing.T) {
	type stateChange struct {
		previousState int
		currentState  int
	}

	var stateChanges []stateChange

	client := &Client{
		config: ClientConfig{
			StateChangeCallback: func(previousState int, currentState int) {
				stateChanges = append(stateChanges, stateChange{previousState, currentState})
			},
			SendLoopbackPacketCallback: func(clientIndex int, packetData []byte, packetSequence uint64) {},
		},
		time:                  1000.0,
		state:                 ClientStateDisconnected,
		shouldDisconnectState: ClientStateDisconnected,
	}

	client.ConnectLoopback(0, 2)

	check(t, len(stateChanges) == 1)
	check(t, stateChanges[0].previousState == ClientStateDisconnected)
	check(t, stateChanges[0].currentState == ClientStateConnected)
	check(t, client.State() == ClientStateConnected)
	check(t, client.Loopback())
	check(t, client.Index() == 0)
	check(t, client.MaxClients() == 2)

	client.DisconnectLoopback()

	check(t, len(stateChanges) == 2)
	check(t, stateChanges[1].previousState == ClientStateConnected)
	check(t, stateChanges[1].currentState == ClientStateDisconnected)
	check(t, client.State() == ClientStateDisconnected)
}

type testLoopbackContext struct {
	client                         *Client
	server                         *Server
	numLoopbackPacketsSentToClient int
	numLoopbackPacketsSentToServer int
}

func TestLoopback(t *testing.T) {
	var context testLoopbackContext

	simulator := newLossySimulator()

	currentTime := 0.0
	deltaTime := 1.0 / 10.0

	expectedPacket := make([]byte, MaxPacketSize)
	for i := range expectedPacket {
		expectedPacket[i] = uint8(i)
	}

	// start the server

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
		SendLoopbackPacketCallback: func(clientIndex int, packetData []byte, packetSequence uint64) {
			check(t, clientIndex == 0)
			check(t, bytes.Equal(packetData, expectedPacket))
			context.numLoopbackPacketsSentToClient++
			context.client.ProcessLoopbackPacket(packetData, packetSequence)
		},
	}

	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	maxClients := 2

	startServerOneSecondEarlier(server, maxClients)

	context.server = server

	// connect a loopback client in slot 0

	clientConfig := &ClientConfig{
		NetworkSimulator: simulator,
		SendLoopbackPacketCallback: func(clientIndex int, packetData []byte, packetSequence uint64) {
			check(t, clientIndex == 0)
			check(t, bytes.Equal(packetData, expectedPacket))
			context.numLoopbackPacketsSentToServer++
			context.server.ProcessLoopbackPacket(clientIndex, packetData, packetSequence)
		},
	}

	loopbackClient, err := NewClient("[::]:50000", clientConfig, currentTime)
	check(t, err == nil)
	defer loopbackClient.Close()

	loopbackClient.ConnectLoopback(0, maxClients)
	context.client = loopbackClient

	check(t, loopbackClient.Index() == 0)
	check(t, loopbackClient.Loopback())
	check(t, loopbackClient.MaxClients() == maxClients)
	check(t, loopbackClient.State() == ClientStateConnected)

	clientID := randomUint64()
	server.ConnectLoopbackClient(0, clientID, nil)

	check(t, server.ClientLoopback(0))
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	// connect a regular client in the other slot

	regularClient, err := NewClient("[::]:50001", clientConfig, currentTime)
	check(t, err == nil)
	defer regularClient.Close()

	connectToken := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

	regularClient.Connect(connectToken)

	pumpUntilConnected(simulator, regularClient, server, &currentTime, deltaTime)

	check(t, regularClient.State() == ClientStateConnected)
	check(t, regularClient.Index() == 1)
	check(t, server.ClientConnected(0))
	check(t, server.ClientConnected(1))
	check(t, server.ClientLoopback(0))
	check(t, !server.ClientLoopback(1))
	check(t, server.NumConnectedClients() == 2)

	// test that we can exchange packets for the regular client and the loopback client

	exchangePackets := func() (loopbackClientReceived, regularClientReceived, loopbackServerReceived, regularServerReceived int) {
		for {
			simulator.Update(currentTime)

			regularClient.Update(currentTime)

			server.Update(currentTime)

			loopbackClient.SendPacket(expectedPacket)

			regularClient.SendPacket(expectedPacket)

			server.SendPacket(0, expectedPacket)

			server.SendPacket(1, expectedPacket)

			for {
				packet, _ := loopbackClient.ReceivePacket()
				if packet == nil {
					break
				}
				check(t, bytes.Equal(packet, expectedPacket))
				loopbackClientReceived++
			}

			for {
				packet, _ := regularClient.ReceivePacket()
				if packet == nil {
					break
				}
				check(t, bytes.Equal(packet, expectedPacket))
				regularClientReceived++
			}

			for {
				packet, _ := server.ReceivePacket(0)
				if packet == nil {
					break
				}
				check(t, bytes.Equal(packet, expectedPacket))
				loopbackServerReceived++
			}

			for {
				packet, _ := server.ReceivePacket(1)
				if packet == nil {
					break
				}
				check(t, bytes.Equal(packet, expectedPacket))
				regularServerReceived++
			}

			if loopbackClientReceived >= 10 && loopbackServerReceived >= 10 &&
				regularClientReceived >= 10 && regularServerReceived >= 10 {
				break
			}

			if regularClient.State() <= ClientStateDisconnected {
				break
			}

			currentTime += deltaTime
		}
		return
	}

	loopbackClientReceived, regularClientReceived, loopbackServerReceived, regularServerReceived := exchangePackets()

	check(t, loopbackClientReceived >= 10)
	check(t, loopbackServerReceived >= 10)
	check(t, regularClientReceived >= 10)
	check(t, regularServerReceived >= 10)
	check(t, context.numLoopbackPacketsSentToClient >= 10)
	check(t, context.numLoopbackPacketsSentToServer >= 10)

	// verify that we can disconnect the loopback client

	check(t, server.ClientLoopback(0))
	check(t, server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 2)

	server.DisconnectLoopbackClient(0)

	check(t, !server.ClientLoopback(0))
	check(t, !server.ClientConnected(0))
	check(t, server.NumConnectedClients() == 1)

	loopbackClient.DisconnectLoopback()

	check(t, loopbackClient.State() == ClientStateDisconnected)

	// verify that we can reconnect the loopback client

	clientID = randomUint64()
	server.ConnectLoopbackClient(0, clientID, nil)

	check(t, server.ClientLoopback(0))
	check(t, !server.ClientLoopback(1))
	check(t, server.ClientConnected(0))
	check(t, server.ClientConnected(1))
	check(t, server.NumConnectedClients() == 2)

	loopbackClient.ConnectLoopback(0, maxClients)

	check(t, loopbackClient.Index() == 0)
	check(t, loopbackClient.Loopback())
	check(t, loopbackClient.MaxClients() == maxClients)
	check(t, loopbackClient.State() == ClientStateConnected)

	// verify that we can exchange packets for both regular and loopback client post reconnect

	context.numLoopbackPacketsSentToClient = 0
	context.numLoopbackPacketsSentToServer = 0

	loopbackClientReceived, regularClientReceived, loopbackServerReceived, regularServerReceived = exchangePackets()

	check(t, loopbackClientReceived >= 10)
	check(t, loopbackServerReceived >= 10)
	check(t, regularClientReceived >= 10)
	check(t, regularServerReceived >= 10)
	check(t, context.numLoopbackPacketsSentToClient >= 10)
	check(t, context.numLoopbackPacketsSentToServer >= 10)

	// verify the regular client times out but loopback client doesn't

	currentTime += 100000.0

	server.Update(currentTime)

	check(t, server.ClientConnected(0))
	check(t, !server.ClientConnected(1))

	loopbackClient.Update(currentTime)

	check(t, loopbackClient.State() == ClientStateConnected)

	// verify that disconnect all clients leaves loopback clients alone

	server.DisconnectAllClients()

	check(t, server.ClientConnected(0))
	check(t, !server.ClientConnected(1))
	check(t, server.ClientLoopback(0))
}

func TestClientServerSocketReceiveBurst(t *testing.T) {
	requireFunctional(t)
	currentTime := 0.0
	deltaTime := 1.0 / 10.0
	serverAddress := "127.0.0.1:40000"

	client, err := NewClient("127.0.0.1:50000", nil, currentTime)
	check(t, err == nil)
	defer client.Close()

	serverConfig := &ServerConfig{
		ProtocolID: testProtocolID,
		PrivateKey: testPrivateKey,
	}

	server, err := NewServer(serverAddress, serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectToken := generateTestConnectToken(t, serverAddress, testConnectTokenExpiry, testTimeoutSeconds, randomUint64())
	client.Connect(connectToken)

	for {
		client.Update(currentTime)
		server.Update(currentTime)
		if client.State() <= ClientStateDisconnected || client.State() == ClientStateConnected {
			break
		}
		time.Sleep(10 * time.Millisecond)
		currentTime += deltaTime
	}

	check(t, client.State() == ClientStateConnected)
	check(t, server.NumConnectedClients() == 1)

	sender, err := net.Dial("udp4", serverAddress)
	check(t, err == nil)
	defer func() { _ = sender.Close() }()

	// real UDP may drop any one datagram, so each attempt sends the burst and then the
	// payload again, until the server receives the payload or the attempts run out. the
	// burst is sent on every attempt, so a receive channel too small to hold it drops the
	// payload on every attempt, not just the first.

	expected := []byte("valid client payload after burst")
	received := false

	for attempt := 0; attempt < 50 && !received; attempt++ {
		for i := 0; i < 2000; i++ {
			_, err = sender.Write([]byte{0})
			check(t, err == nil)
		}

		client.SendPacket(expected)
		client.Update(currentTime)

		time.Sleep(50 * time.Millisecond)

		currentTime += deltaTime
		server.Update(currentTime)

		for {
			packet, _ := server.ReceivePacket(0)
			if packet == nil {
				break
			}
			check(t, bytes.Equal(packet, expected))
			received = true
		}
	}

	if !received {
		t.Fatalf("the server never received the client payload %q after a burst", expected)
	}
}

// packetTaggingCodepoint is the DSCP value enablePacketTagging sets
// (expedited forwarding).
const packetTaggingCodepoint = 46

// packetTaggingSockopt returns the socket option level and name that
// enablePacketTagging sets, and false on platforms where tagging is not
// implemented. IPV6_TCLASS is not declared in package syscall on every
// platform, so its value is given per platform.
func packetTaggingSockopt(ipv6 bool) (level, opt int, ok bool) {
	switch runtime.GOOS {
	case "darwin", "linux", "freebsd", "openbsd", "netbsd":
	default:
		return 0, 0, false
	}
	if !ipv6 {
		return syscall.IPPROTO_IP, syscall.IP_TOS, true
	}
	switch runtime.GOOS {
	case "linux":
		return syscall.IPPROTO_IPV6, 67, true
	case "darwin":
		return syscall.IPPROTO_IPV6, 36, true
	default:
		return syscall.IPPROTO_IPV6, 61, true
	}
}

// getsockoptInt calls get with fd converted to its descriptor type, which is
// int on unix and syscall.Handle on Windows.
func getsockoptInt[T ~int | ~uintptr](get func(T, int, int) (int, error), fd uintptr, level, opt int) (int, error) {
	return get(T(fd), level, opt)
}

// checkPacketTaggingApplied fails the test unless conn carries the codepoint
// enablePacketTagging sets.
func checkPacketTaggingApplied(t *testing.T, conn *net.UDPConn, ipv6 bool) {
	t.Helper()
	level, opt, ok := packetTaggingSockopt(ipv6)
	if !ok {
		return
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("get raw connection: %v", err)
	}
	var value int
	var sockoptErr error
	if err := rawConn.Control(func(fd uintptr) {
		value, sockoptErr = getsockoptInt(syscall.GetsockoptInt, fd, level, opt)
	}); err != nil {
		t.Fatalf("control raw connection: %v", err)
	}
	if sockoptErr != nil {
		t.Fatalf("read packet tagging socket option: %v", sockoptErr)
	}
	if value != packetTaggingCodepoint {
		t.Fatalf("expected packet tagging codepoint %d, got %d", packetTaggingCodepoint, value)
	}
}

// TestPacketTagging enables packet tagging process-wide, so it restores the
// flag when the test finishes to keep later tests unaffected.
func TestPacketTagging(t *testing.T) {
	requireFunctional(t)
	// IMPORTANT: Packet tagging is off by default because it doesn't play well with some older home routers
	// See https://learn.microsoft.com/en-us/gaming/gdk/_content/gc/networking/overviews/qos-packet-tagging
	// However, I really recommend providing players with a way to turn it on, since it can significantly reduce
	// jitter playing over Wi-Fi.

	// Cleanups run in reverse order, so check the restored value after the flag
	// has been reset.
	t.Cleanup(func() {
		if packetTaggingEnabled {
			t.Error("packet tagging was left enabled")
		}
	})
	t.Cleanup(func() { packetTaggingEnabled = false })

	EnablePacketTagging()

	{
		serverAddress := "127.0.0.1:40000"

		server, err := NewServer(serverAddress, nil, 0.0)
		check(t, err == nil)
		checkPacketTaggingApplied(t, server.socketHolder.ipv4.conn, false)

		client, err := NewClient("127.0.0.1:50000", nil, 0.0)
		check(t, err == nil)
		checkPacketTaggingApplied(t, client.socketHolder.ipv4.conn, false)

		connectToken := generateTestConnectToken(t, serverAddress, testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

		client.Connect(connectToken)

		client.Close()

		server.Close()
	}

	{
		serverAddress := "[::1]:40000"

		server, err := NewServer(serverAddress, nil, 0.0)
		check(t, err == nil)
		checkPacketTaggingApplied(t, server.socketHolder.ipv6.conn, true)

		client, err := NewClient("[::1]:50000", nil, 0.0)
		check(t, err == nil)
		checkPacketTaggingApplied(t, client.socketHolder.ipv6.conn, true)

		connectToken := generateTestConnectToken(t, serverAddress, testConnectTokenExpiry, testTimeoutSeconds, randomUint64())

		client.Connect(connectToken)

		client.Close()

		server.Close()
	}
}

func TestClientPacketFromOtherAddressLeavesReplayProtection(t *testing.T) {
	client, err := NewClient("127.0.0.1:50000", &ClientConfig{
		OverrideSendAndReceive: true,
		SendPacketOverride:     testSendPacketOverride,
		ReceivePacketOverride:  testReceivePacketOverride,
	}, 0.0)
	check(t, err == nil)
	defer client.Close()

	packetKey := GenerateKey()
	copy(client.readPacketKey[:], packetKey)
	client.hasServerNonce = true
	client.connectToken.protocolID = testProtocolID

	// the connected client sends disconnect packets when closed, so give it its own write key
	copy(client.writePacketKey[:], GenerateKey())

	serverAddress, err := ParseAddress("127.0.0.1:40000")
	check(t, err == nil)
	otherAddress, err := ParseAddress("127.0.0.1:40001")
	check(t, err == nil)
	client.serverAddress = serverAddress

	client.clientIndex = 0
	client.maxClients = 1

	client.setState(ClientStateConnected)

	mostRecentSequence := client.replayProtection.mostRecentSequence

	packet := &connectionKeepAlive{clientIndex: 0, maxClients: 1}

	var buffer [maxPacketBytes]byte

	// a packet that authenticates under the client's key, but comes from another address,
	// must not move the client's replay protection
	bytesWritten := writePacket(packet, buffer[:], 1000000, packetKey, testProtocolID)
	check(t, bytesWritten > 0)

	client.ProcessPacket(&otherAddress, buffer[:bytesWritten])

	check(t, client.replayProtection.mostRecentSequence == mostRecentSequence)

	// and the client still accepts the next packet from its server
	client.time = 10.0

	bytesWritten = writePacket(packet, buffer[:], 1, packetKey, testProtocolID)
	check(t, bytesWritten > 0)

	client.ProcessPacket(&serverAddress, buffer[:bytesWritten])

	check(t, client.lastPacketReceiveTime == 10.0)
}

func TestKeepAliveRejectsOutOfRangeIndexAndMaxClients(t *testing.T) {
	serverAddress := Address{Type: AddressIPv4, IPv4: [4]byte{127, 0, 0, 1}, Port: 40000}
	cases := []struct {
		name        string
		clientIndex int32
		maxClients  int32
	}{
		{name: "client index", clientIndex: -1, maxClients: 8},
		{name: "max clients", clientIndex: 0, maxClients: 2147483647},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &Client{
				state:         ClientStateSendingConnectionResponse,
				serverAddress: serverAddress,
				clientIndex:   3,
				maxClients:    8,
			}
			client.processPacketInternal(&serverAddress, &connectionKeepAlive{
				clientIndex: tc.clientIndex,
				maxClients:  tc.maxClients,
			}, 1)
			if client.Index() != 3 || client.MaxClients() != 8 {
				t.Fatalf("out-of-range keep-alive stored index=%d maxClients=%d", client.Index(), client.MaxClients())
			}
			if client.State() != ClientStateSendingConnectionResponse {
				t.Fatalf("out-of-range keep-alive was accepted, state=%d", client.State())
			}
		})
	}
}

func TestConnectionRequestMappingExpiresWithConnectToken(t *testing.T) {
	simulator := NewNetworkSimulator()

	currentTime := 1000.0

	serverConfig := &ServerConfig{
		ProtocolID:       testProtocolID,
		PrivateKey:       testPrivateKey,
		NetworkSimulator: simulator,
	}
	server, err := NewServer("[::1]:40000", serverConfig, currentTime)
	check(t, err == nil)
	defer server.Close()

	startServerOneSecondEarlier(server, 1)

	connectTokenData := generateTestConnectToken(t, "[::1]:40000", testConnectTokenExpiry, -1, randomUint64())

	var token connectToken
	check(t, token.read(connectTokenData) == nil)

	from, err := ParseAddress("[::1]:50000")
	check(t, err == nil)

	packet := &connectionRequest{
		versionInfo:                 versionInfo,
		protocolID:                  testProtocolID,
		connectTokenExpireTimestamp: token.expireTimestamp,
		connectTokenNonce:           token.nonce,
		connectTokenData:            token.privateData,
	}
	RandomBytes(packet.clientSalt[:])

	check(t, decryptConnectTokenPrivate(packet.connectTokenData[:],
		testProtocolID,
		packet.connectTokenExpireTimestamp,
		packet.connectTokenNonce[:],
		testPrivateKey[:]) == nil)

	// the request arrives with two seconds left on its connect token

	previousNowUnix := nowUnix
	nowUnix = func() uint64 { return token.expireTimestamp - 2 }
	defer func() { nowUnix = previousNowUnix }()

	server.processConnectionRequestPacket(&from, packet, nowUnix())

	check(t, server.encryptionManager.findEncryptionMapping(&from, currentTime) != -1)

	// the handshake is never completed, so the pending mapping must not outlive the connect token

	afterTokenExpires := currentTime + 3.0

	check(t, server.encryptionManager.findEncryptionMapping(&from, afterTokenExpires) == -1)
}

// A connection response is accepted only with the challenge that was sent on its
// own encryption mapping. A client holding connect token B must not connect with
// token A's challenge (and so A's client id and user data, leaving A's history
// entry unspent), and a second request for one token on one mapping leaves its
// first challenge valid. Socketless: packets are captured from the send override
// and fed to the server directly at a fixed Unix time.
func TestConnectionResponseRefusesAnotherMappingsChallenge(t *testing.T) {
	const serverAddress = "[::1]:40000"
	var sent []struct {
		to   Address
		data []byte
	}
	server, err := NewServer(serverAddress, &ServerConfig{
		ProtocolID:             testProtocolID,
		PrivateKey:             testPrivateKey,
		OverrideSendAndReceive: true,
		SendPacketOverride: func(to *Address, data []byte) {
			sent = append(sent, struct {
				to   Address
				data []byte
			}{*to, bytes.Clone(data)})
		},
		ReceivePacketOverride: func() ([]byte, Address, bool) { return nil, Address{}, false },
	}, 0)
	check(t, err == nil)
	defer server.Close()

	const now = uint64(1700000000)
	previousNowUnix := nowUnix
	nowUnix = func() uint64 { return now - 1 }
	server.Start(4)
	nowUnix = func() uint64 { return now }
	defer func() { nowUnix = previousNowUnix }()

	var tokens [3]connectToken
	for i, spec := range []struct {
		id   uint64
		user byte
	}{{0x1111, 0xA1}, {0x2222, 0xB2}, {0x3333, 0xC3}} {
		userData := bytes.Repeat([]byte{spec.user}, UserDataBytes)
		data, err := GenerateConnectToken([]string{serverAddress}, []string{serverAddress},
			testConnectTokenExpiry, testTimeoutSeconds, spec.id, testProtocolID, testPrivateKey[:], userData)
		check(t, err == nil)
		check(t, tokens[i].read(data) == nil)
	}

	x, err := ParseAddress("[::1]:50000")
	check(t, err == nil)
	y, err := ParseAddress("[::1]:50001")
	check(t, err == nil)

	currentTime := 0.0
	advance := func() {
		currentTime += 0.1
		server.time = currentTime
	}

	request := func(from *Address, token *connectToken, salt byte) connectionChallenge {
		t.Helper()
		advance()
		packet := &connectionRequest{
			versionInfo:                 versionInfo,
			protocolID:                  token.protocolID,
			connectTokenExpireTimestamp: token.expireTimestamp,
			connectTokenNonce:           token.nonce,
			connectTokenData:            token.privateData,
		}
		for i := range packet.clientSalt {
			packet.clientSalt[i] = salt
		}
		check(t, decryptConnectTokenPrivate(packet.connectTokenData[:], testProtocolID,
			packet.connectTokenExpireTimestamp, packet.connectTokenNonce[:], testPrivateKey[:]) == nil)
		server.processConnectionRequestPacket(from, packet, nowUnix())
		index := server.encryptionManager.findEncryptionMapping(from, server.time)
		check(t, index >= 0)
		key := server.encryptionManager.getSendKey(index)
		allowed := [connectionNumPackets]bool{}
		allowed[connectionChallengePacket] = true
		for i := len(sent) - 1; i >= 0; i-- {
			if !sent[i].to.Equal(*from) {
				continue
			}
			var sequence uint64
			p := readPacket(bytes.Clone(sent[i].data), &sequence, key, testProtocolID, 0, 0, nil, &allowed, nil)
			if challenge, ok := p.(*connectionChallenge); ok {
				return *challenge
			}
		}
		t.Fatal("no challenge sent")
		return connectionChallenge{}
	}

	response := func(from *Address, challenge connectionChallenge) {
		advance()
		index := server.encryptionManager.findEncryptionMapping(from, server.time)
		check(t, index >= 0)
		server.processConnectionResponsePacket(from, &connectionResponse{
			challengeTokenSequence: challenge.challengeTokenSequence,
			challengeTokenData:     challenge.challengeTokenData,
		}, index)
	}

	var out strings.Builder
	step := func(name string) {
		fmt.Fprintf(&out, "%s:", name)
		for _, id := range []uint64{0x1111, 0x2222, 0x3333} {
			for slot := 0; slot < server.maxClients; slot++ {
				if server.clientConnected[slot] && server.clientID[slot] == id {
					fmt.Fprintf(&out, " %04x/%02x", id, server.clientUserData[slot][0])
				}
			}
		}
		out.WriteByte('\n')
	}

	challengeA := request(&x, &tokens[0], 0x01)
	step("request-a")
	challengeB := request(&y, &tokens[1], 0x02)
	step("request-b")
	response(&y, challengeA)
	step("response-b-with-a")
	response(&y, challengeB)
	step("response-b-with-b")
	challengeCFirst := request(&x, &tokens[2], 0x03)
	step("request-c-first")
	_ = request(&x, &tokens[2], 0x03)
	step("request-c-second")
	response(&x, challengeA)
	step("response-c-with-a")
	response(&x, challengeCFirst)
	step("response-c-with-c-first")

	want := "request-a:\n" +
		"request-b:\n" +
		"response-b-with-a:\n" +
		"response-b-with-b: 2222/b2\n" +
		"request-c-first: 2222/b2\n" +
		"request-c-second: 2222/b2\n" +
		"response-c-with-a: 2222/b2\n" +
		"response-c-with-c-first: 2222/b2 3333/c3\n"
	if got := out.String(); got != want {
		t.Fatalf("connection response transcript differs:\nwant:\n%s\ngot:\n%s", want, got)
	}
}

// One update reads a limited number of datagrams, however many are waiting, and
// the next update reads on from there.
func TestReceivePacketsStopsAtLimit(t *testing.T) {
	calls, waiting := 0, 0
	receive := func() ([]byte, Address, bool) {
		calls++
		if waiting == 0 {
			return nil, Address{}, false
		}
		waiting--
		return []byte{0xFF}, Address{}, true // no packet starts with this byte
	}
	send := func(*Address, []byte) {}

	server, err := NewServer("[::1]:40000", &ServerConfig{
		ProtocolID:             testProtocolID,
		PrivateKey:             testPrivateKey,
		OverrideSendAndReceive: true,
		SendPacketOverride:     send,
		ReceivePacketOverride:  receive,
	}, 0)
	check(t, err == nil)
	defer server.Close()
	server.Start(1)

	waiting = serverMaxReceivePackets + 10
	server.Update(0.1)
	check(t, calls == serverMaxReceivePackets)
	server.Update(0.2)
	check(t, calls == serverMaxReceivePackets+10+1)

	client, err := NewClient("[::1]:50000", &ClientConfig{
		OverrideSendAndReceive: true,
		SendPacketOverride:     send,
		ReceivePacketOverride:  receive,
	}, 0)
	check(t, err == nil)
	defer client.Close()

	calls, waiting = 0, clientMaxReceivePackets+10
	client.Update(0.1)
	check(t, calls == clientMaxReceivePackets)
	client.Update(0.2)
	check(t, calls == clientMaxReceivePackets+10+1)
}
