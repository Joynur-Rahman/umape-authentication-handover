#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/wifi-module.h"
#include "ns3/mobility-module.h"
#include "ns3/olsr-helper.h"
#include "ns3/ipv4-routing-helper.h"
#include "umape-worker-client.h"

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <map>
#include <iomanip>
#include <chrono>
#include <stdexcept>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("UMAPENetworkCoupled");
static void
PhyRxBeginTrace(
    uint32_t nodeId,
    Ptr<const Packet> packet,
    RxPowerWattPerChannelBand rxPowersW)
{
    double rssiDbm = -1000.0;

    if (!rxPowersW.empty())
    {
        rssiDbm = WToDbm(rxPowersW.begin()->second);
    }

    std::cout << "[PHY RX BEGIN]"
              << " Time=" << Simulator::Now().GetSeconds()
              << "s Node=" << nodeId
              << " PacketSize=" << packet->GetSize()
              << " RSSI=" << rssiDbm << " dBm"
              << std::endl;
}
static void
PhyRxEndTrace(uint32_t nodeId, Ptr<const Packet> packet)
{
    std::cout << "[PHY RX END]"
              << " Time=" << Simulator::Now().GetSeconds()
              << "s Node=" << nodeId
              << " PacketSize=" << packet->GetSize()
              << std::endl;
}

static void
PhyRxDropTrace(
    uint32_t nodeId,
    Ptr<const Packet> packet,
    WifiPhyRxfailureReason reason)
{
    std::cout << "[PHY RX DROP]"
              << " Time=" << Simulator::Now().GetSeconds()
              << "s Node=" << nodeId
              << " PacketSize=" << packet->GetSize()
              << " Reason=" << reason
              << std::endl;
}
struct StageStats
{
    std::string sender;
    std::string receiver;
    uint32_t size = 0;
    bool sent = false;
    bool received = false;
    double delayMs = 0.0;
};

class UMAPECoordinator : public Application
{
public:
    void Setup(
        Ptr<Node> vehicle,
        Ptr<Node> uav1,
        Ptr<Node> rsu1,
        Ptr<Node> uav2,
        Ptr<Node> rsu2,
        Ipv4Address vehicleAddress,
        Ipv4Address uav1Address,
        Ipv4Address rsu1Address,
        Ipv4Address uav2Address,
        Ipv4Address rsu2Address)
    {
        m_vehicle = vehicle;

        // Preserve existing UAV-1 authentication references.
        m_uav = uav1;
        m_rsu = rsu1;

        // Add target UAV and its associated RSU.
        m_uav2 = uav2;
        m_rsu2 = rsu2;

        m_vehicleAddress = vehicleAddress;
        m_uavAddress = uav1Address;
        m_rsuAddress = rsu1Address;

        m_uav2Address = uav2Address;
        m_rsu2Address = rsu2Address;
    }

private:

    Ptr<Node> m_vehicle;
    Ptr<Node> m_uav;
    Ptr<Node> m_rsu;
    Ptr<Node> m_uav2;
    Ptr<Node> m_rsu2;

    Ipv4Address m_vehicleAddress;
    Ipv4Address m_uavAddress;
    Ipv4Address m_rsuAddress;
    Ipv4Address m_uav2Address;
    Ipv4Address m_rsu2Address;

    Ptr<Socket> m_vehicleRx;
    Ptr<Socket> m_uavRxM1;
    Ptr<Socket> m_uavRxM3;
    Ptr<Socket> m_rsuRx;

    Ptr<Socket> m_uav2RxM1;
    Ptr<Socket> m_uav2RxM3;
    Ptr<Socket> m_rsu2Rx;

    Ptr<Socket> m_vehicleTx;
    Ptr<Socket> m_uavTxRSU;
    Ptr<Socket> m_uavTxVehicle;
    Ptr<Socket> m_rsuTx;

    Ptr<Socket> m_vehicleTxUav2;
    Ptr<Socket> m_uav2TxRSU;
    Ptr<Socket> m_uav2TxVehicle;
    Ptr<Socket> m_rsu2Tx;

    UmapeWorkerClient m_worker;

    std::map<std::string, StageStats> m_stats;
    std::map<std::string, Time> m_sendTimes;

    Time m_firstSend;
    Time m_lastReceive;
    Time m_authStart;
    Time m_authCompletion;
    EventId m_authTimeoutEvent;
    std::string m_authStatus = "NOT_STARTED";
    double m_totalCryptoProcessingMs = 0.0;
    double m_totalWorkerRoundTripMs = 0.0;

    std::map<std::string, double> m_processingTimes;
    std::map<std::string, double> m_workerRoundTripTimes;

    bool m_started = false;
    bool m_authenticated = false;
    bool m_failed = false;

    uint32_t m_totalBytes = 0;

    // Active authentication session: 1 = UAV-1, 2 = UAV-2.
    uint32_t m_activeSession = 1;

    std::string SessionKey(const std::string& name) const
    {
        return "S" + std::to_string(m_activeSession) + "_" + name;
    }

    void StartApplication() override
    {
        std::cout << "\n[COORDINATOR] Initializing sockets...\n";

        if (!m_worker.Connect("127.0.0.1", 8766))
        {
            NS_FATAL_ERROR(
                "Cannot connect to Python handover worker at 127.0.0.1:8766"
            );
        }

        std::cout << "[COORDINATOR] Python handover worker connected.\n";

        // Initialize the TA, two RSUs, two UAVs and one vehicle.
        std::string initializationResponse =
            m_worker.Request("INITIALIZE");

        CheckWorkerResponse(initializationResponse);

        std::cout << "[COORDINATOR] Python worker initialized.\n";

        // Vehicle receives M4.
        m_vehicleRx = Socket::CreateSocket(
            m_vehicle,
            UdpSocketFactory::GetTypeId()
        );

        if (m_vehicleRx->Bind(
                InetSocketAddress(Ipv4Address::GetAny(), 9004)) != 0)
        {
            NS_FATAL_ERROR("Vehicle receiver bind failed");
        }

        m_vehicleRx->SetRecvCallback(
            MakeCallback(&UMAPECoordinator::ReceiveM4, this)
        );

        // UAV receives M1.
        m_uavRxM1 = Socket::CreateSocket(
            m_uav,
            UdpSocketFactory::GetTypeId()
        );

        if (m_uavRxM1->Bind(
                InetSocketAddress(Ipv4Address::GetAny(), 9001)) != 0)
        {
            NS_FATAL_ERROR("UAV M1 receiver bind failed");
        }

        m_uavRxM1->SetRecvCallback(
            MakeCallback(&UMAPECoordinator::ReceiveM1, this)
        );

        // UAV receives M3.
        m_uavRxM3 = Socket::CreateSocket(
            m_uav,
            UdpSocketFactory::GetTypeId()
        );

        if (m_uavRxM3->Bind(
                InetSocketAddress(Ipv4Address::GetAny(), 9003)) != 0)
        {
            NS_FATAL_ERROR("UAV M3 receiver bind failed");
        }

        m_uavRxM3->SetRecvCallback(
            MakeCallback(&UMAPECoordinator::ReceiveM3, this)
        );

        // RSU receives M2.
        m_rsuRx = Socket::CreateSocket(
            m_rsu,
            UdpSocketFactory::GetTypeId()
        );

        if (m_rsuRx->Bind(
                InetSocketAddress(Ipv4Address::GetAny(), 9002)) != 0)
        {
            NS_FATAL_ERROR("RSU receiver bind failed");
        }

        m_rsuRx->SetRecvCallback(
            MakeCallback(&UMAPECoordinator::ReceiveM2, this)
        );

        // Vehicle -> UAV.
        m_vehicleTx = Socket::CreateSocket(
            m_vehicle,
            UdpSocketFactory::GetTypeId()
        );

        m_vehicleTx->Connect(
            InetSocketAddress(m_uavAddress, 9001)
        );

        // UAV -> RSU.
        m_uavTxRSU = Socket::CreateSocket(
            m_uav,
            UdpSocketFactory::GetTypeId()
        );

        m_uavTxRSU->Connect(
            InetSocketAddress(m_rsuAddress, 9002)
        );

        // UAV -> Vehicle.
        m_uavTxVehicle = Socket::CreateSocket(
            m_uav,
            UdpSocketFactory::GetTypeId()
        );

        m_uavTxVehicle->Connect(
            InetSocketAddress(m_vehicleAddress, 9004)
        );

        // RSU -> UAV.
        m_rsuTx = Socket::CreateSocket(
            m_rsu,
            UdpSocketFactory::GetTypeId()
        );

        m_rsuTx->Connect(
            InetSocketAddress(m_uavAddress, 9003)
        );

        // UAV-2 receives M1.
        m_uav2RxM1 = Socket::CreateSocket(
            m_uav2,
            UdpSocketFactory::GetTypeId()
        );

        if (m_uav2RxM1->Bind(
                InetSocketAddress(Ipv4Address::GetAny(), 9001)) != 0)
        {
            NS_FATAL_ERROR("UAV-2 M1 receiver bind failed");
        }

        m_uav2RxM1->SetRecvCallback(
            MakeCallback(&UMAPECoordinator::ReceiveM1, this)
        );

        // UAV-2 receives M3.
        m_uav2RxM3 = Socket::CreateSocket(
            m_uav2,
            UdpSocketFactory::GetTypeId()
        );

        if (m_uav2RxM3->Bind(
                InetSocketAddress(Ipv4Address::GetAny(), 9003)) != 0)
        {
            NS_FATAL_ERROR("UAV-2 M3 receiver bind failed");
        }

        m_uav2RxM3->SetRecvCallback(
            MakeCallback(&UMAPECoordinator::ReceiveM3, this)
        );

        // RSU-2 receives M2.
        m_rsu2Rx = Socket::CreateSocket(
            m_rsu2,
            UdpSocketFactory::GetTypeId()
        );

        if (m_rsu2Rx->Bind(
                InetSocketAddress(Ipv4Address::GetAny(), 9002)) != 0)
        {
            NS_FATAL_ERROR("RSU-2 receiver bind failed");
        }

        m_rsu2Rx->SetRecvCallback(
            MakeCallback(&UMAPECoordinator::ReceiveM2, this)
        );

        // Vehicle -> UAV-2.
        m_vehicleTxUav2 = Socket::CreateSocket(
            m_vehicle,
            UdpSocketFactory::GetTypeId()
        );

        m_vehicleTxUav2->Connect(
            InetSocketAddress(m_uav2Address, 9001)
        );

        // UAV-2 -> RSU-2.
        m_uav2TxRSU = Socket::CreateSocket(
            m_uav2,
            UdpSocketFactory::GetTypeId()
        );

        m_uav2TxRSU->Connect(
            InetSocketAddress(m_rsu2Address, 9002)
        );

        // UAV-2 -> Vehicle.
        m_uav2TxVehicle = Socket::CreateSocket(
            m_uav2,
            UdpSocketFactory::GetTypeId()
        );

        m_uav2TxVehicle->Connect(
            InetSocketAddress(m_vehicleAddress, 9004)
        );

        // RSU-2 -> UAV-2.
        m_rsu2Tx = Socket::CreateSocket(
            m_rsu2,
            UdpSocketFactory::GetTypeId()
        );

        m_rsu2Tx->Connect(
            InetSocketAddress(m_uav2Address, 9003)
        );

        // Allow OLSR to establish routes before authentication.
        Simulator::Schedule(
            Seconds(16.0),
            &UMAPECoordinator::StartAuthentication,
            this
        );
    }

    void StopApplication() override
    {
        m_worker.Close();

        CloseSocket(m_vehicleRx);
        CloseSocket(m_uavRxM1);
        CloseSocket(m_uavRxM3);
        CloseSocket(m_rsuRx);

        CloseSocket(m_uav2RxM1);
        CloseSocket(m_uav2RxM3);
        CloseSocket(m_rsu2Rx);

        CloseSocket(m_vehicleTx);
        CloseSocket(m_uavTxRSU);
        CloseSocket(m_uavTxVehicle);
        CloseSocket(m_rsuTx);

        CloseSocket(m_vehicleTxUav2);
        CloseSocket(m_uav2TxRSU);
        CloseSocket(m_uav2TxVehicle);
        CloseSocket(m_rsu2Tx);
    }

    void CloseSocket(Ptr<Socket>& socket)
    {
        if (socket)
        {
            socket->Close();
            socket = nullptr;
        }
    }

    void StartAuthentication()
    {
        if (m_failed)
            return;

        try
        {
            std::cout << "\n========== STARTING UMAPE ==========\n";

            // Authentication latency starts before M1 generation.
            m_authStart = Simulator::Now();
            m_authStatus = "IN_PROGRESS";

            m_authTimeoutEvent = Simulator::Schedule(
                Seconds(5.0),
                &UMAPECoordinator::AuthenticationTimeout,
                this
            );

            auto wallStart = std::chrono::steady_clock::now();

            std::string response = m_worker.Request("START_UAV1");

            auto wallEnd = std::chrono::steady_clock::now();

            double workerMs =
                std::chrono::duration<double, std::milli>(
                    wallEnd - wallStart
                ).count();

            CheckWorkerResponse(response);

            if (UmapeWorkerClient::GetJsonString(
                    response, "message") != "M1")
            {
                throw std::runtime_error("Expected M1 from worker");
            }

            double cryptoMs =
                UmapeWorkerClient::GetJsonNumber(
                    response, "processing_ms"
                );

            auto payload = UmapeWorkerClient::Base64Decode(
                UmapeWorkerClient::GetJsonString(
                    response, "payload")
            );

            m_processingTimes[SessionKey("START")] = cryptoMs;
            m_workerRoundTripTimes[SessionKey("START")] = workerMs;

             m_totalCryptoProcessingMs += cryptoMs;
             m_totalWorkerRoundTripMs += workerMs;

             std::cout
                << "[LATENCY] M1 generation: "
                << cryptoMs << " ms\n"
                << "[TCP] START round trip: "
                << workerMs << " ms\n";

            m_started = true;

            // Simulate Vehicle processing before transmitting M1.
            Simulator::Schedule(
                Seconds(cryptoMs / 1000.0),
                &UMAPECoordinator::SendMessage,
                this,
                std::string("M1"),
                m_vehicleTx,
                payload
            );
        }
        catch (const std::exception& e)
        {
            Fail(e.what());
        }
    }

    void CheckWorkerResponse(const std::string& response)
    {
        if (!UmapeWorkerClient::IsOk(response))
        {
            throw std::runtime_error(
                "Python authentication rejected: " + response
            );
        }
    }

    void SendMessage(
        const std::string& name,
        Ptr<Socket> socket,
        std::vector<uint8_t> payload)
    {
        if (m_failed || m_authenticated)
            return;

        Ptr<Packet> packet = Create<Packet>(
            payload.data(),
            payload.size()
        );


	int result = socket->Send(packet);

	if (result < 0)
	{
	    std::cerr
	        << "\n[UDP SEND ERROR]"
	        << "\nMessage: " << name
	        << "\nSocket errno: "
	        << static_cast<int>(socket->GetErrno())
	        << "\nSimulation time: "
	        << Simulator::Now().GetSeconds()
	        << " seconds\n";

	    throw std::runtime_error(
	        "UDP send failed for " + name
	    );
	}

        const std::string key = SessionKey(name);
        StageStats& stage = m_stats[key];

        stage.sent = true;
        stage.size = payload.size();

        const std::string uavName =
            (m_activeSession == 1) ? "UAV-1" : "UAV-2";
        const std::string rsuName =
            (m_activeSession == 1) ? "RSU-1" : "RSU-2";

        if (name == "M1")
        {
            stage.sender = "Vehicle";
            stage.receiver = uavName;
            m_firstSend = Simulator::Now();
        }
        else if (name == "M2")
        {
            stage.sender = uavName;
            stage.receiver = rsuName;
        }
        else if (name == "M3")
        {
            stage.sender = rsuName;
            stage.receiver = uavName;
        }
        else if (name == "M4")
        {
            stage.sender = uavName;
            stage.receiver = "Vehicle";
        }

        m_sendTimes[key] = Simulator::Now();

        std::cout
            << "\n[SENT] " << name
            << " | " << payload.size()
            << " bytes"
            << " | " << Simulator::Now().GetSeconds()
            << " seconds\n";
    }

    std::vector<uint8_t> ReceivePayload(Ptr<Socket> socket)
    {
        Address from;
        Ptr<Packet> packet = socket->RecvFrom(from);

        if (!packet)
            throw std::runtime_error("Empty UDP packet");

        uint32_t size = packet->GetSize();

        if (size == 0)
            throw std::runtime_error("Zero-length UDP payload");

        std::vector<uint8_t> payload(size);

        packet->CopyData(payload.data(), size);

        return payload;
    }

    void RecordReception(const std::string& name, uint32_t size)
    {
        const std::string key = SessionKey(name);

        m_stats[key].received = true;

        m_stats[key].delayMs =
            (Simulator::Now() - m_sendTimes.at(key)).GetSeconds()
            * 1000.0;

        m_lastReceive = Simulator::Now();
        m_totalBytes += size;

        std::cout
            << "\n[RECEIVED] " << name
            << " | " << size << " bytes"
            << " | Network delay: "
            << m_stats[key].delayMs << " ms\n";
    }

    void ProcessMessage(
        const std::string& operation,
        const std::string& expectedMessage,
        const std::string& nextMessage,
        Ptr<Socket> nextSocket,
        const std::string& receivedName,
        Ptr<Socket> receiveSocket)
    {
        if (m_failed || m_authenticated)
            return;

        try
        {
            auto received = ReceivePayload(receiveSocket);

            RecordReception(receivedName, received.size());

            std::cout
                << "[PYTHON] Invoking "
                << operation << " after UDP reception.\n";

            auto start = std::chrono::steady_clock::now();

            std::string response = m_worker.Request(
                operation,
                &received
            );

            auto end = std::chrono::steady_clock::now();

            double processingMs =
                std::chrono::duration<double, std::milli>(
                    end - start
                ).count();

            std::cout
                << "[PYTHON] " << operation
                << " completed in " << processingMs
                << " ms\n";

            CheckWorkerResponse(response);

            std::string generated =
                UmapeWorkerClient::GetJsonString(
                    response, "message"
                );

            if (generated != expectedMessage)
            {
                throw std::runtime_error(
                    "Unexpected message generated by Python"
                );
            }

            auto nextPayload =
                UmapeWorkerClient::Base64Decode(
                    UmapeWorkerClient::GetJsonString(
                        response, "payload"
                    )
                );

            double cryptoMs =
                UmapeWorkerClient::GetJsonNumber(
                    response, "processing_ms"
                );

            const std::string metricKey = SessionKey(operation);

            m_processingTimes[metricKey] = cryptoMs;
            m_workerRoundTripTimes[metricKey] = processingMs;

            m_totalCryptoProcessingMs += cryptoMs;
            m_totalWorkerRoundTripMs += processingMs;

            std::cout
                << "[LATENCY] " << operation
                << " cryptographic processing: "
                << cryptoMs << " ms\n";

            Simulator::Schedule(
                Seconds(cryptoMs / 1000.0),
                &UMAPECoordinator::SendMessage,
                this,
                nextMessage,
                nextSocket,
                nextPayload
            );
        }
        catch (const std::exception& e)
        {
            Fail(e.what());
        }
    }

    void ReceiveM1(Ptr<Socket> socket)
    {
        Ptr<Socket> nextSocket =
            (socket == m_uav2RxM1) ? m_uav2TxRSU : m_uavTxRSU;

        ProcessMessage(
            "RECEIVE_M1", "M2", "M2",
            nextSocket, "M1", socket
        );
    }

    void ReceiveM2(Ptr<Socket> socket)
    {
        Ptr<Socket> nextSocket =
            (socket == m_rsu2Rx) ? m_rsu2Tx : m_rsuTx;

        ProcessMessage(
            "RECEIVE_M2", "M3", "M3",
            nextSocket, "M2", socket
        );
    }

    void ReceiveM3(Ptr<Socket> socket)
    {
        Ptr<Socket> nextSocket =
            (socket == m_uav2RxM3) ? m_uav2TxVehicle : m_uavTxVehicle;

        ProcessMessage(
            "RECEIVE_M3", "M4", "M4",
            nextSocket, "M3", socket
        );
    }

    void ReceiveM4(Ptr<Socket> socket)
    {
        if (m_failed || m_authenticated)
            return;

        try
        {
            auto received = ReceivePayload(socket);

            RecordReception("M4", received.size());

            std::cout
                << "[PYTHON] Invoking RECEIVE_M4 after UDP reception.\n";

            auto start = std::chrono::steady_clock::now();

            std::string response = m_worker.Request(
                "RECEIVE_M4",
                &received
            );

            auto end = std::chrono::steady_clock::now();

            double workerMs =
                std::chrono::duration<double, std::milli>(
                    end - start
                ).count();

            CheckWorkerResponse(response);

            if (response.find("\"authentication\": \"SUCCESS\"")
                    == std::string::npos
                && response.find("\"authentication\":\"SUCCESS\"")
                    == std::string::npos)
            {
                throw std::runtime_error(
                    "Final authentication unsuccessful"
                );
            }

            if (response.find("\"session_key_match\": true")
                    == std::string::npos
                && response.find("\"session_key_match\":true")
                    == std::string::npos)
            {
                throw std::runtime_error(
                    "Session key agreement not confirmed"
                );
            }

            double cryptoMs =
                UmapeWorkerClient::GetJsonNumber(
                    response, "processing_ms"
                );

            m_processingTimes[SessionKey("RECEIVE_M4")] = cryptoMs;
            m_workerRoundTripTimes[SessionKey("RECEIVE_M4")] = workerMs;

            m_totalCryptoProcessingMs += cryptoMs;
            m_totalWorkerRoundTripMs += workerMs;

            std::cout
                << "[LATENCY] Vehicle M4 verification: "
                << cryptoMs << " ms\n"
                << "[TCP] RECEIVE_M4 round trip: "
                << workerMs << " ms\n";

            // Authentication completes only after vehicle processing.
            Simulator::Schedule(
                Seconds(cryptoMs / 1000.0),
                &UMAPECoordinator::FinalizeAuthentication,
                this
            );
        }
        catch (const std::exception& e)
        {
            Fail(e.what());
        }
    }
    void AuthenticationTimeout()
    {
        if (m_failed || m_authenticated)
            return;

        m_failed = true;
        m_authStatus = "TIMEOUT";

        std::cerr
            << "\n[AUTHENTICATION TIMEOUT] "
            << "Authentication did not complete within 5 seconds.\n";
    }
    void FinalizeAuthentication()
    {
        if (m_failed || m_authenticated)
            return;

        m_authCompletion = Simulator::Now();
        m_authenticated = true;
        m_authStatus = "SUCCESS";
        m_authTimeoutEvent.Cancel();
        double authLatencyMs =
            (m_authCompletion - m_authStart).GetSeconds()
            * 1000.0;

        std::cout
            << "\n====================================\n"
            << "AUTHENTICATION SUCCESS\n"
            << "SESSION KEY AGREEMENT VERIFIED\n"
            << "====================================\n";

        std::cout
            << "[LATENCY] End-to-end authentication latency: "
            << authLatencyMs << " ms\n";
    }
    void Fail(const std::string& reason)
    {
        if (m_failed || m_authenticated)
            return;

        m_failed = true;
        m_authStatus = "FAILED";
        m_authTimeoutEvent.Cancel();
        std::cerr
            << "\n[AUTHENTICATION FAILED] "
            << reason << "\n";

        std::cerr
            << "[COORDINATOR] No further messages will be generated.\n";
    }

public:

    void PrintResults(const std::string& resultFile)
    {
        std::ofstream csv(resultFile);

        csv << "Message,Sender,Receiver,SizeBytes,"
            << "Sent,Received,NetworkDelayMs\n";

        uint32_t tx = 0;
        uint32_t rx = 0;
        double totalDelay = 0.0;

        std::cout
            << "\n========== NETWORK-COUPLED RESULTS ==========\n";

        for (auto& item : m_stats)
        {
            const std::string& name = item.first;
            StageStats& s = item.second;

            tx += s.sent ? 1 : 0;
            rx += s.received ? 1 : 0;

            if (s.received)
                totalDelay += s.delayMs;

            std::cout
                << name
                << " | Bytes: " << s.size
                << " | Sent: " << s.sent
                << " | Received: " << s.received
                << " | Delay: " << s.delayMs << " ms\n";

            csv << name << ","
                << s.sender << ","
                << s.receiver << ","
                << s.size << ","
                << s.sent << ","
                << s.received << ","
                << s.delayMs << "\n";
        }

        double pdr = tx
            ? static_cast<double>(rx) / tx * 100.0
            : 0.0;

        double avgDelay = rx
            ? totalDelay / rx
            : 0.0;

        double duration = 0.0;

        if (rx > 0)
        {
            duration =
                (m_lastReceive - m_firstSend).GetSeconds();
        }

        double throughput = duration > 0
            ? (m_totalBytes * 8.0) / duration / 1000000.0
            : 0.0;

        std::cout
            << "\nMessages transmitted: " << tx
            << "\nMessages received: " << rx
            << "\nPDR: " << pdr << "%"
            << "\nAverage network delay: " << avgDelay << " ms"
            << "\nAuthentication status: " << m_authStatus
            << "\nAuthentication success: "
            << (m_authenticated ? "YES" : "NO")
            << "\nSession key agreement: "
            << (m_authenticated ? "YES" : "NO")
            << "\nApplication payload throughput: "
            << throughput << " Mbps\n";
        double authLatencyMs = m_authenticated
            ? (m_authCompletion - m_authStart).GetSeconds() * 1000.0
            : 0.0;

        std::cout
            << "\n========== CRYPTOGRAPHIC PROCESSING ==========\n";

        for (const auto& item : m_processingTimes)
        {
            std::cout
                << item.first << ": "
                << item.second << " ms\n";
        }

        std::cout
            << "Total cryptographic processing: "
            << m_totalCryptoProcessingMs << " ms\n"

            << "\n========== PYTHON WORKER TIMING ==========\n"
            << "Total TCP worker round-trip: "
            << m_totalWorkerRoundTripMs << " ms\n"

            << "\n========== AUTHENTICATION TIMING ==========\n"
            << "End-to-end authentication latency: "
            << authLatencyMs << " ms\n";
        csv.close();

        std::cout << "\nCSV saved: " << resultFile << "\n";
    }
};

// ----------------------------------------------------
// MAIN
// ----------------------------------------------------


static void
StartVehicleMotion(Ptr<Node> vehicle, double speed)
{
    auto mobility =
        vehicle->GetObject<ConstantVelocityMobilityModel>();

    mobility->SetVelocity(Vector(speed, 0.0, 0.0));

    std::cout << "\n[MOBILITY] Vehicle movement started."
              << " Speed=" << speed << " m/s"
              << " Time=" << Simulator::Now().GetSeconds()
              << " s\n";
}

static void
StopVehicleMotion(Ptr<Node> vehicle)
{
    auto mobility =
        vehicle->GetObject<ConstantVelocityMobilityModel>();

    mobility->SetVelocity(Vector(0.0, 0.0, 0.0));

    std::cout << "\n[MOBILITY] Vehicle movement stopped."
              << " Time=" << Simulator::Now().GetSeconds()
              << " s\n";
}

static void
LogVehiclePosition(Ptr<Node> vehicle, std::string label)
{
    auto mobility = vehicle->GetObject<MobilityModel>();
    Vector position = mobility->GetPosition();

    std::cout << "[POSITION] " << label
              << " | x=" << position.x
              << " m | y=" << position.y
              << " m | time="
              << Simulator::Now().GetSeconds()
              << " s\n";
}

int main(int argc, char* argv[])
{
    double simulationTime = 50.0;
    double maxRange = 70.0;
    double vehicleStartX = 20.0;
    double uav2X = 120.0;
    double vehicleSpeed = 5.0;

    std::string resultFile =
        "/home/joynur-rahman/umape-authentication-handover/"
        "ns3_integration/results/umape_two_uav_mobility_stage1.csv";

    CommandLine cmd(__FILE__);

    cmd.AddValue("simulationTime", "Simulation duration", simulationTime);
    cmd.AddValue("maxRange", "Maximum radio propagation range", maxRange);
    cmd.AddValue("vehicleStartX", "Vehicle initial X position", vehicleStartX);
    cmd.AddValue("uav2X", "UAV-2 X position", uav2X);
    cmd.AddValue("vehicleSpeed", "Vehicle speed in m/s", vehicleSpeed);
    cmd.AddValue("resultFile", "CSV output path", resultFile);

    cmd.Parse(argc, argv);

    NodeContainer nodes;
    nodes.Create(5);

    Ptr<Node> vehicle = nodes.Get(0);
    Ptr<Node> uav1 = nodes.Get(1);
    Ptr<Node> rsu1 = nodes.Get(2);
    Ptr<Node> uav2 = nodes.Get(3);
    Ptr<Node> rsu2 = nodes.Get(4);

    // ------------------------------------------------
    // Wi-Fi ad hoc network
    // ------------------------------------------------

    WifiHelper wifi;
    wifi.SetStandard(WIFI_STANDARD_80211g);

    YansWifiChannelHelper channel =
        YansWifiChannelHelper::Default();

    channel.AddPropagationLoss(
        "ns3::RangePropagationLossModel",
        "MaxRange",
        DoubleValue(maxRange)
    );

    YansWifiPhyHelper phy;
    phy.SetChannel(channel.Create());

    phy.SetPreambleDetectionModel(
        "ns3::ThresholdPreambleDetectionModel",
        "Threshold", DoubleValue(4.0),
        "MinimumRssi", DoubleValue(-86.0)
    );

    WifiMacHelper mac;
    mac.SetType("ns3::AdhocWifiMac");

    NetDeviceContainer devices =
        wifi.Install(phy, mac, nodes);

    for (uint32_t i = 0; i < devices.GetN(); ++i)
    {
        Ptr<WifiNetDevice> wifiDevice =
            DynamicCast<WifiNetDevice>(devices.Get(i));

        Ptr<WifiPhy> wifiPhy = wifiDevice->GetPhy();

        wifiPhy->TraceConnectWithoutContext(
            "PhyRxBegin",
            MakeBoundCallback(&PhyRxBeginTrace, i));

        wifiPhy->TraceConnectWithoutContext(
            "PhyRxEnd",
            MakeBoundCallback(&PhyRxEndTrace, i));

        wifiPhy->TraceConnectWithoutContext(
            "PhyRxDrop",
            MakeBoundCallback(&PhyRxDropTrace, i));
    }

    phy.EnablePcap("/tmp/umape-two-uav", devices, true);

    // ------------------------------------------------
    // Mobility configuration
    // ------------------------------------------------

    // Vehicle: constant velocity model.
    MobilityHelper vehicleMobility;

    Ptr<ListPositionAllocator> vehiclePosition =
        CreateObject<ListPositionAllocator>();

    vehiclePosition->Add(
        Vector(vehicleStartX, 0.0, 0.0));

    vehicleMobility.SetPositionAllocator(vehiclePosition);

    vehicleMobility.SetMobilityModel(
        "ns3::ConstantVelocityMobilityModel");

    vehicleMobility.Install(vehicle);

    auto vehicleModel =
        vehicle->GetObject<ConstantVelocityMobilityModel>();

    vehicleModel->SetVelocity(Vector(0.0, 0.0, 0.0));

    // UAVs and RSUs: fixed positions.
    NodeContainer fixedNodes;
    fixedNodes.Add(uav1);
    fixedNodes.Add(rsu1);
    fixedNodes.Add(uav2);
    fixedNodes.Add(rsu2);

    Ptr<ListPositionAllocator> fixedPositions =
        CreateObject<ListPositionAllocator>();

    fixedPositions->Add(Vector(0.0, 0.0, 0.0));
    fixedPositions->Add(Vector(10.0, 0.0, 0.0));
    fixedPositions->Add(Vector(uav2X, 0.0, 0.0));
    fixedPositions->Add(Vector(uav2X - 10.0, 0.0, 0.0));

    MobilityHelper fixedMobility;

    fixedMobility.SetPositionAllocator(fixedPositions);

    fixedMobility.SetMobilityModel(
        "ns3::ConstantPositionMobilityModel");

    fixedMobility.Install(fixedNodes);

    // ------------------------------------------------
    // OLSR routing
    // ------------------------------------------------

    OlsrHelper olsr;

    Ipv4ListRoutingHelper list;
    list.Add(olsr, 10);

    InternetStackHelper internet;
    internet.SetRoutingHelper(list);
    internet.Install(nodes);

    AsciiTraceHelper routingTrace;

    Ptr<OutputStreamWrapper> routingStream =
        routingTrace.CreateFileStream(
            "/tmp/umape-two-uav-routing-table.txt");

    Ipv4RoutingHelper::PrintRoutingTableAllAt(
        Seconds(15.0),
        routingStream);

    // ------------------------------------------------
    // IP addressing
    // ------------------------------------------------

    Ipv4AddressHelper address;

    address.SetBase(
        "10.1.1.0",
        "255.255.255.0");

    Ipv4InterfaceContainer interfaces =
        address.Assign(devices);

    Ipv4Address vehicleAddress = interfaces.GetAddress(0);
    Ipv4Address uav1Address = interfaces.GetAddress(1);
    Ipv4Address rsu1Address = interfaces.GetAddress(2);
    Ipv4Address uav2Address = interfaces.GetAddress(3);
    Ipv4Address rsu2Address = interfaces.GetAddress(4);

    std::cout
        << "\n========== FIVE-NODE TOPOLOGY ==========\n"
        << "Vehicle: " << vehicleAddress
        << "\nUAV-1: " << uav1Address
        << "\nRSU-1: " << rsu1Address
        << "\nUAV-2: " << uav2Address
        << "\nRSU-2: " << rsu2Address
        << "\n========================================\n";

    // ------------------------------------------------
    // Existing single-session authentication via UAV-1
    // ------------------------------------------------

    Ptr<UMAPECoordinator> coordinator =
        CreateObject<UMAPECoordinator>();

    coordinator->Setup(
        vehicle,
        uav1,
        rsu1,
        uav2,
        rsu2,
        vehicleAddress,
        uav1Address,
        rsu1Address,
        uav2Address,
        rsu2Address
    );

    vehicle->AddApplication(coordinator);

    coordinator->SetStartTime(Seconds(1.0));
    coordinator->SetStopTime(Seconds(simulationTime - 1.0));

    // Initial UMAPE authentication starts at simulation time 16 s.
    // Vehicle movement begins after the expected completion.
    Simulator::Schedule(
        Seconds(17.5),
        &LogVehiclePosition,
        vehicle,
        std::string("Before movement"));

    Simulator::Schedule(
        Seconds(18.0),
        &StartVehicleMotion,
        vehicle,
        vehicleSpeed);

    Simulator::Schedule(
        Seconds(31.0),
        &LogVehiclePosition,
        vehicle,
        std::string("During movement"));

    Simulator::Schedule(
        Seconds(45.0),
        &StopVehicleMotion,
        vehicle);

    Simulator::Schedule(
        Seconds(45.1),
        &LogVehiclePosition,
        vehicle,
        std::string("After movement"));

    std::cout
        << "\nStarting five-node UMAPE mobility stage 1...\n";

    Simulator::Stop(Seconds(simulationTime));
    Simulator::Run();

    coordinator->PrintResults(resultFile);

    Simulator::Destroy();

    return 0;
}
