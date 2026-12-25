#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/ipv4-list-routing.h"
#include "ns3/olsr-routing-protocol.h"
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

static Ptr<olsr::RoutingProtocol>
GetOlsrProtocol(Ptr<Node> node)
{
    Ptr<Ipv4> ipv4 = node->GetObject<Ipv4>();

    if (!ipv4)
    {
        return nullptr;
    }

    Ptr<Ipv4RoutingProtocol> root = ipv4->GetRoutingProtocol();

    Ptr<Ipv4ListRouting> listRouting =
        DynamicCast<Ipv4ListRouting>(root);

    if (!listRouting)
    {
        return DynamicCast<olsr::RoutingProtocol>(root);
    }

    for (uint32_t i = 0;
         i < listRouting->GetNRoutingProtocols();
         ++i)
    {
        int16_t priority = 0;

        Ptr<Ipv4RoutingProtocol> protocol =
            listRouting->GetRoutingProtocol(i, priority);

        Ptr<olsr::RoutingProtocol> olsrProtocol =
            DynamicCast<olsr::RoutingProtocol>(protocol);

        if (olsrProtocol)
        {
            return olsrProtocol;
        }
    }

    return nullptr;
}

static void
DumpOlsrNodeState(
    Ptr<Node> node,
    const std::string& nodeName,
    const std::string& timestamp)
{
    Ptr<olsr::RoutingProtocol> protocol =
        GetOlsrProtocol(node);

    std::cout
        << "\n========== OLSR DIAGNOSTIC =========="
        << "\nTime: " << timestamp
        << "\nNode: " << nodeName
        << " (Node ID " << node->GetId() << ")"
        << "\nSimulation time: "
        << Simulator::Now().GetSeconds()
        << " s\n";

    if (!protocol)
    {
        std::cout << "ERROR: OLSR protocol not found.\n";
        return;
    }

    std::cout << "\n[ONE-HOP NEIGHBORS]\n";

    const auto& neighbors = protocol->GetNeighbors();

    if (neighbors.empty())
    {
        std::cout << "None\n";
    }

    for (const auto& neighbor : neighbors)
    {
        std::cout
            << "Neighbor: " << neighbor.neighborMainAddr
            << " | Status: "
            << (neighbor.status == olsr::NeighborTuple::STATUS_SYM
                    ? "SYMMETRIC"
                    : "NOT_SYMMETRIC")
            << "\n";
    }

    std::cout << "\n[TWO-HOP NEIGHBORS]\n";

    const auto& twoHopNeighbors =
        protocol->GetTwoHopNeighbors();

    if (twoHopNeighbors.empty())
    {
        std::cout << "None\n";
    }

    for (const auto& neighbor : twoHopNeighbors)
    {
        std::cout
            << "Via: " << neighbor.neighborMainAddr
            << " | Two-hop destination: "
            << neighbor.twoHopNeighborAddr
            << " | Expires at: "
            << neighbor.expirationTime.GetSeconds()
            << " s\n";
    }

    std::cout << "\n[OLSR ROUTING TABLE]\n";

    const auto routes = protocol->GetRoutingTableEntries();

    if (routes.empty())
    {
        std::cout << "None\n";
    }

    for (const auto& route : routes)
    {
        std::cout
            << "Destination: " << route.destAddr
            << " | Next hop: " << route.nextAddr
            << " | Interface: " << route.interface
            << " | Hops: " << route.distance
            << "\n";
    }

    std::cout << "=====================================\n";
}

static void
DumpOlsrStateAtTime(
    Ptr<Node> uav2,
    Ptr<Node> rsu2,
    const std::string& timestamp)
{
    DumpOlsrNodeState(uav2, "UAV-2", timestamp);
    DumpOlsrNodeState(rsu2, "RSU-2", timestamp);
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

struct AuthSessionState
{
    bool started = false;
    bool authenticated = false;
    bool failed = false;

    Time authStart = Seconds(0);
    Time authCompletion = Seconds(0);
    EventId timeoutEvent;

    std::string status = "NOT_STARTED";

    Time firstSend = Seconds(0);
    Time lastReceive = Seconds(0);
    uint32_t totalBytes = 0;

    double totalCryptoProcessingMs = 0.0;
    double totalWorkerRoundTripMs = 0.0;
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
    double m_totalCryptoProcessingMs = 0.0;
    double m_totalWorkerRoundTripMs = 0.0;

    std::map<std::string, double> m_processingTimes;
    std::map<std::string, double> m_workerRoundTripTimes;

    // Independent state for each UAV authentication session.
    std::map<uint32_t, AuthSessionState> m_sessions;

    bool m_handoverStarted = false;

    uint32_t m_totalBytes = 0;

    // Active authentication session: 1 = UAV-1, 2 = UAV-2.
    uint32_t m_activeSession = 1;

    AuthSessionState& GetSession(uint32_t sessionId)
    {
        return m_sessions[sessionId];
    }

    std::string SessionKey(
        uint32_t sessionId,
        const std::string& name) const
    {
        return "S" + std::to_string(sessionId) + "_" + name;
    }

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
            this,
            uint32_t(1)
        );

        // Begin checking for a target-UAV change shortly after
        // vehicle movement starts at simulation time 18.0 seconds.
        Simulator::Schedule(
            Seconds(17.25),
            &UMAPECoordinator::CheckHandover,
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

    void StartAuthentication(uint32_t sessionId)
    {
        AuthSessionState& session = GetSession(sessionId);

        if (session.failed || session.authenticated)
            return;

        m_activeSession = sessionId;

        try
        {
            std::cout
                << "\n========== STARTING UMAPE SESSION "
                << sessionId << " ==========\n";

            // Authentication latency starts before M1 generation.
            session.started = true;
            session.authStart = Simulator::Now();
            session.status = "IN_PROGRESS";

            // Temporary compatibility with the existing single-session
            // timeout and reporting code.
            m_authStart = session.authStart;

            session.timeoutEvent = Simulator::Schedule(
                Seconds(5.0),
                &UMAPECoordinator::AuthenticationTimeout,
                this,
                sessionId
            );

            auto wallStart = std::chrono::steady_clock::now();

            const std::string operation =
                (sessionId == 1) ? "START_UAV1" : "START_UAV2";

            std::string response = m_worker.Request(operation);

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

            const std::string startKey =
                SessionKey(sessionId, "START");

            m_processingTimes[startKey] = cryptoMs;
            m_workerRoundTripTimes[startKey] = workerMs;

            session.totalCryptoProcessingMs += cryptoMs;
            session.totalWorkerRoundTripMs += workerMs;

            m_totalCryptoProcessingMs += cryptoMs;
            m_totalWorkerRoundTripMs += workerMs;

             std::cout
                << "[LATENCY] M1 generation: "
                << cryptoMs << " ms\n"
                << "[TCP] START round trip: "
                << workerMs << " ms\n";


            // Simulate Vehicle processing before transmitting M1.
            Ptr<Socket> initialSocket =
                (sessionId == 1) ? m_vehicleTx : m_vehicleTxUav2;

            Simulator::Schedule(
                Seconds(cryptoMs / 1000.0),
                &UMAPECoordinator::SendMessage,
                this,
                sessionId,
                std::string("M1"),
                initialSocket,
                payload
            );
        }
        catch (const std::exception& e)
        {
            Fail(sessionId, e.what());
        }
    }

    void CheckHandover()
    {
        if (m_handoverStarted)
            return;

        AuthSessionState& session1 = GetSession(1);

        // Do not change serving UAV before the original session succeeds.
        if (session1.failed)
            return;

        // If authentication is still running, check again.
        if (!session1.authenticated)
        {
            if (Simulator::Now() < Seconds(44.0))
            {
                Simulator::Schedule(
                    Seconds(0.25),
                    &UMAPECoordinator::CheckHandover,
                    this
                );
            }
            return;
        }

        Ptr<MobilityModel> vehicleMobility =
            m_vehicle->GetObject<MobilityModel>();

        Ptr<MobilityModel> uav1Mobility =
            m_uav->GetObject<MobilityModel>();

        Ptr<MobilityModel> uav2Mobility =
            m_uav2->GetObject<MobilityModel>();

        if (!vehicleMobility || !uav1Mobility || !uav2Mobility)
        {
            std::cerr << "[HANDOVER] Mobility model unavailable.\n";
            return;
        }

        const Vector vehiclePosition = vehicleMobility->GetPosition();
        const Vector uav1Position = uav1Mobility->GetPosition();
        const Vector uav2Position = uav2Mobility->GetPosition();

        const double distanceToUav1 =
            CalculateDistance(vehiclePosition, uav1Position);

        const double distanceToUav2 =
            CalculateDistance(vehiclePosition, uav2Position);

        // Identify the mobility-based handover candidate.
        const bool uav2Reachable = distanceToUav2 <= 70.0;
        const bool uav2IsCloser =
            (distanceToUav2 + 10.0) < distanceToUav1;

        const bool mobilityCandidate =
            uav2Reachable && uav2IsCloser;

        // Check Vehicle -> UAV-2 route (required for M1).
        bool vehicleHasUav2Route = false;
        auto vehicleOlsr = GetOlsrProtocol(m_vehicle);

        if (vehicleOlsr)
        {
            for (const auto& route :
                 vehicleOlsr->GetRoutingTableEntries())
            {
                if (route.destAddr == m_uav2Address)
                {
                    vehicleHasUav2Route = true;
                    break;
                }
            }
        }

        // Check UAV-2 -> Vehicle route (required for M4).
        bool uav2HasVehicleRoute = false;
        auto uav2Olsr = GetOlsrProtocol(m_uav2);

        if (uav2Olsr)
        {
            for (const auto& route :
                 uav2Olsr->GetRoutingTableEntries())
            {
                if (route.destAddr == m_vehicleAddress)
                {
                    uav2HasVehicleRoute = true;
                    break;
                }
            }
        }

        const bool bidirectionalRouteReady =
            vehicleHasUav2Route && uav2HasVehicleRoute;

        if (mobilityCandidate && bidirectionalRouteReady)
        {
            m_handoverStarted = true;

            std::cout
                << "\\n========== MOBILITY HANDOVER TRIGGER ==========\\n"
                << "Simulation time: "
                << Simulator::Now().GetSeconds() << " s\\n"
                << "Vehicle-to-UAV-1 distance: "
                << distanceToUav1 << " m\\n"
                << "Vehicle-to-UAV-2 distance: "
                << distanceToUav2 << " m\\n"
                << "Vehicle -> UAV-2 OLSR route: READY\\n"
                << "UAV-2 -> Vehicle OLSR route: READY\\n"
                << "Starting full UMAPE re-authentication with UAV-2.\\n"
                << "===============================================\\n";

            StartAuthentication(2);
            return;
        }

        // Continue monitoring until the vehicle stops moving.
        if (Simulator::Now() < Seconds(44.0))
        {
            Simulator::Schedule(
                Seconds(0.25),
                &UMAPECoordinator::CheckHandover,
                this
            );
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
        uint32_t sessionId,
        const std::string& name,
        Ptr<Socket> socket,
        std::vector<uint8_t> payload)
    {
        AuthSessionState& session = GetSession(sessionId);

        if (session.failed || session.authenticated)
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

        const std::string key = SessionKey(sessionId, name);
        StageStats& stage = m_stats[key];

        stage.sent = true;
        stage.size = payload.size();

        const std::string uavName =
            (sessionId == 1) ? "UAV-1" : "UAV-2";
        const std::string rsuName =
            (sessionId == 1) ? "RSU-1" : "RSU-2";

        if (name == "M1")
        {
            stage.sender = "Vehicle";
            stage.receiver = uavName;
            session.firstSend = Simulator::Now();
            m_firstSend = session.firstSend;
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

    std::vector<uint8_t> ReceivePayload(
        Ptr<Socket> socket,
        Address* sender = nullptr)
    {
        Address from;
        Ptr<Packet> packet = socket->RecvFrom(from);

        if (sender)
            *sender = from;

        if (!packet)
            throw std::runtime_error("Empty UDP packet");

        uint32_t size = packet->GetSize();

        if (size == 0)
            throw std::runtime_error("Zero-length UDP payload");

        std::vector<uint8_t> payload(size);

        packet->CopyData(payload.data(), size);

        return payload;
    }

    void RecordReception(
        uint32_t sessionId,
        const std::string& name,
        uint32_t size)
    {
        const std::string key = SessionKey(sessionId, name);
        AuthSessionState& session = GetSession(sessionId);

        m_stats[key].received = true;

        auto sendTime = m_sendTimes.find(key);
        if (sendTime == m_sendTimes.end())
        {
            throw std::runtime_error(
                "Reception has no matching send timestamp: " + key
            );
        }

        m_stats[key].delayMs =
            (Simulator::Now() - sendTime->second).GetSeconds()
            * 1000.0;

        session.lastReceive = Simulator::Now();
        session.totalBytes += size;

        // Preserve aggregate counters for the existing report.
        m_lastReceive = Simulator::Now();
        m_totalBytes += size;

        std::cout
            << "\\n[RECEIVED] " << key
            << " | " << size << " bytes"
            << " | Network delay: "
            << m_stats[key].delayMs << " ms\\n";
    }

        void ProcessMessage(
        uint32_t sessionId,
        const std::string& operation,
        const std::string& expectedMessage,
        const std::string& nextMessage,
        Ptr<Socket> nextSocket,
        const std::string& receivedName,
        Ptr<Socket> receiveSocket)
    {
        const AuthSessionState& currentSession =
            GetSession(sessionId);

        if (currentSession.failed || currentSession.authenticated)
            return;

        m_activeSession = sessionId;

        try
        {
            auto received = ReceivePayload(receiveSocket);

            RecordReception(sessionId, receivedName, received.size());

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

            const std::string metricKey =
                SessionKey(sessionId, operation);

            m_processingTimes[metricKey] = cryptoMs;
            m_workerRoundTripTimes[metricKey] = processingMs;

            AuthSessionState& session = GetSession(sessionId);
            session.totalCryptoProcessingMs += cryptoMs;
            session.totalWorkerRoundTripMs += processingMs;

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
                sessionId,
                nextMessage,
                nextSocket,
                nextPayload
            );
        }
        catch (const std::exception& e)
        {
            Fail(sessionId, e.what());
        }
    }

    void ReceiveM1(Ptr<Socket> socket)
    {
        const uint32_t sessionId =
            (socket == m_uav2RxM1) ? 2 : 1;

        Ptr<Socket> nextSocket =
            (socket == m_uav2RxM1) ? m_uav2TxRSU : m_uavTxRSU;

        ProcessMessage(
            sessionId, "RECEIVE_M1", "M2", "M2",
            nextSocket, "M1", socket
        );
    }

    void ReceiveM2(Ptr<Socket> socket)
    {
        const uint32_t sessionId =
            (socket == m_rsu2Rx) ? 2 : 1;

        Ptr<Socket> nextSocket =
            (socket == m_rsu2Rx) ? m_rsu2Tx : m_rsuTx;

        ProcessMessage(
            sessionId, "RECEIVE_M2", "M3", "M3",
            nextSocket, "M2", socket
        );
    }

    void ReceiveM3(Ptr<Socket> socket)
    {
        const uint32_t sessionId =
            (socket == m_uav2RxM3) ? 2 : 1;

        Ptr<Socket> nextSocket =
            (socket == m_uav2RxM3) ? m_uav2TxVehicle : m_uavTxVehicle;

        ProcessMessage(
            sessionId, "RECEIVE_M3", "M4", "M4",
            nextSocket, "M3", socket
        );
    }

    void ReceiveM4(Ptr<Socket> socket)
    {
        uint32_t sessionId = 0;

        try
        {
            Address sender;
            auto received = ReceivePayload(socket, &sender);

            if (!InetSocketAddress::IsMatchingType(sender))
                throw std::runtime_error(
                    "M4 sender is not an IPv4 UDP endpoint"
                );

            Ipv4Address source =
                InetSocketAddress::ConvertFrom(sender).GetIpv4();

            if (source == m_uavAddress)
                sessionId = 1;
            else if (source == m_uav2Address)
                sessionId = 2;
            else
                throw std::runtime_error(
                    "M4 received from an unrecognized UAV address"
                );

            AuthSessionState& session = GetSession(sessionId);

            if (session.failed || session.authenticated)
                return;

            m_activeSession = sessionId;
            RecordReception(sessionId, "M4", received.size());

            std::cout
                << "[PYTHON] Invoking RECEIVE_M4 for session "
                << sessionId << ".\n";

            auto start = std::chrono::steady_clock::now();
            std::string response =
                m_worker.Request("RECEIVE_M4", &received);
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
                throw std::runtime_error(
                    "Final authentication unsuccessful"
                );

            if (response.find("\"session_key_match\": true")
                    == std::string::npos
                && response.find("\"session_key_match\":true")
                    == std::string::npos)
                throw std::runtime_error(
                    "Session key agreement not confirmed"
                );

            if (sessionId == 2
                && response.find("\"fresh_session_key\": true")
                    == std::string::npos
                && response.find("\"fresh_session_key\":true")
                    == std::string::npos)
                throw std::runtime_error(
                    "UAV-2 session key freshness not confirmed"
                );

            double cryptoMs =
                UmapeWorkerClient::GetJsonNumber(
                    response, "processing_ms"
                );

            const std::string metricKey =
                SessionKey(sessionId, "RECEIVE_M4");

            m_processingTimes[metricKey] = cryptoMs;
            m_workerRoundTripTimes[metricKey] = workerMs;

            session.totalCryptoProcessingMs += cryptoMs;
            session.totalWorkerRoundTripMs += workerMs;

            m_totalCryptoProcessingMs += cryptoMs;
            m_totalWorkerRoundTripMs += workerMs;

            Simulator::Schedule(
                Seconds(cryptoMs / 1000.0),
                &UMAPECoordinator::FinalizeAuthentication,
                this,
                sessionId
            );
        }
        catch (const std::exception& e)
        {
            if (sessionId != 0)
                Fail(sessionId, e.what());
            else
                std::cerr << "[M4 ERROR] " << e.what() << "\n";
        }
    }

        void AuthenticationTimeout(uint32_t sessionId)
    {
        AuthSessionState& session = GetSession(sessionId);

        if (session.failed || session.authenticated)
            return;

        session.failed = true;
        session.status = "TIMEOUT";


        std::cerr
            << "\n[AUTHENTICATION TIMEOUT] Session "
            << sessionId
            << " did not complete within 5 seconds.\n";
    }

        void FinalizeAuthentication(uint32_t sessionId)
    {
        AuthSessionState& session = GetSession(sessionId);

        if (session.failed || session.authenticated)
            return;

        session.authCompletion = Simulator::Now();
        session.authenticated = true;
        session.status = "SUCCESS";
        session.timeoutEvent.Cancel();

        m_authCompletion = session.authCompletion;

        double authLatencyMs =
            (session.authCompletion - session.authStart).GetSeconds()
            * 1000.0;

        std::cout
            << "\n====================================\n"
            << "AUTHENTICATION SUCCESS - SESSION "
            << sessionId << "\n"
            << "SESSION KEY AGREEMENT VERIFIED\n"
            << "====================================\n"
            << "[LATENCY] Session " << sessionId
            << " end-to-end authentication latency: "
            << authLatencyMs << " ms\n";
    }

        void Fail(uint32_t sessionId, const std::string& reason)
    {
        AuthSessionState& session = GetSession(sessionId);

        if (session.failed || session.authenticated)
            return;

        session.failed = true;
        session.status = "FAILED";
        session.timeoutEvent.Cancel();


        std::cerr
            << "\n[AUTHENTICATION FAILED] Session "
            << sessionId << ": " << reason << "\n";

        std::cerr
            << "[COORDINATOR] Session "
            << sessionId
            << " will not generate further messages.\n";
    }


public:

    void PrintResults(const std::string& resultFile)
    {
        std::ofstream csv(resultFile);

        if (!csv.is_open())
        {
            throw std::runtime_error(
                "Cannot open results file: " + resultFile
            );
        }

        csv << "SessionId,Message,Sender,Receiver,SizeBytes,"
            << "Sent,Received,NetworkDelayMs,PDRPercent,"
            << "AverageNetworkDelayMs,TotalReceivedBytes,"
            << "CryptoProcessingMs,WorkerRoundTripMs,"
            << "AuthenticationLatencyMs,AuthenticationStatus,"
            << "SessionKeyVerified,AuthenticationPayloadThroughputMbps\n";

        std::cout
            << "\n========== PER-SESSION NETWORK RESULTS ==========\n";

        for (uint32_t sessionId = 1; sessionId <= 2; ++sessionId)
        {
            const auto sessionIt = m_sessions.find(sessionId);

            AuthSessionState emptySession;
            const AuthSessionState& session =
                (sessionIt != m_sessions.end())
                    ? sessionIt->second
                    : emptySession;

            const std::string prefix =
                "S" + std::to_string(sessionId) + "_";

            uint32_t tx = 0;
            uint32_t rx = 0;
            double totalDelay = 0.0;
            uint32_t messageCount = 0;

            for (const auto& item : m_stats)
            {
                if (item.first.rfind(prefix, 0) != 0)
                    continue;

                const StageStats& stage = item.second;

                tx += stage.sent ? 1 : 0;
                rx += stage.received ? 1 : 0;
                messageCount++;

                if (stage.received)
                    totalDelay += stage.delayMs;
            }

            const double pdr = tx
                ? static_cast<double>(rx) / tx * 100.0
                : 0.0;

            const double averageDelay = rx
                ? totalDelay / rx
                : 0.0;

            const double duration =
                (session.lastReceive > session.firstSend)
                    ? (session.lastReceive - session.firstSend).GetSeconds()
                    : 0.0;

            const double throughput = duration > 0.0
                ? (session.totalBytes * 8.0)
                    / duration / 1000000.0
                : 0.0;

            const double authenticationLatency =
                session.authenticated
                    ? (session.authCompletion - session.authStart)
                        .GetSeconds() * 1000.0
                    : 0.0;

            std::cout
                << "\n---------- SESSION " << sessionId
                << " ----------\n"
                << "Authentication status: " << session.status
                << "\nMessages transmitted: " << tx
                << "\nMessages received: " << rx
                << "\nPDR: " << pdr << "%"
                << "\nAverage network delay: " << averageDelay << " ms"
                << "\nTotal received bytes: " << session.totalBytes
                << "\nCryptographic processing: "
                << session.totalCryptoProcessingMs << " ms"
                << "\nPython worker round-trip: "
                << session.totalWorkerRoundTripMs << " ms"
                << "\nAuthentication latency: "
                << authenticationLatency << " ms"
                << "\nSession key verified: "
                << (session.authenticated ? "YES" : "NO")
                << "\nAuthentication payload throughput: "
                << throughput << " Mbps\n";

            // Write a placeholder row if this session never sent a message.
            if (messageCount == 0)
            {
                csv << sessionId
                    << ",NO_MESSAGES,,,,0,0,0,"
                    << pdr << "," << averageDelay << ","
                    << session.totalBytes << ","
                    << session.totalCryptoProcessingMs << ","
                    << session.totalWorkerRoundTripMs << ","
                    << authenticationLatency << ","
                    << session.status << ","
                    << (session.authenticated ? "YES" : "NO") << ","
                    << throughput << "\n";

                continue;
            }

            // Each message row carries its session's summary metrics.
            for (const auto& item : m_stats)
            {
                if (item.first.rfind(prefix, 0) != 0)
                    continue;

                const StageStats& stage = item.second;

                csv << sessionId << ","
                    << item.first << ","
                    << stage.sender << ","
                    << stage.receiver << ","
                    << stage.size << ","
                    << (stage.sent ? 1 : 0) << ","
                    << (stage.received ? 1 : 0) << ","
                    << stage.delayMs << ","
                    << pdr << ","
                    << averageDelay << ","
                    << session.totalBytes << ","
                    << session.totalCryptoProcessingMs << ","
                    << session.totalWorkerRoundTripMs << ","
                    << authenticationLatency << ","
                    << session.status << ","
                    << (session.authenticated ? "YES" : "NO") << ","
                    << throughput << "\n";

                std::cout
                    << item.first
                    << " | Bytes: " << stage.size
                    << " | Sent: " << stage.sent
                    << " | Received: " << stage.received
                    << " | Delay: " << stage.delayMs << " ms\n";
            }
        }

        csv.close();

        std::cout
            << "\nCSV saved: " << resultFile << "\n";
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

    // Capture OLSR routing convergence during vehicle movement.
    for (const auto& snapshot :
         std::vector<std::pair<double, std::string>>{
             {26.0, "/tmp/umape-routes-26s.txt"},
             {27.0, "/tmp/umape-routes-27s.txt"},
             {28.0, "/tmp/umape-routes-28s.txt"}
         })
    {
        Ptr<OutputStreamWrapper> stream =
            routingTrace.CreateFileStream(snapshot.second);

        Ipv4RoutingHelper::PrintRoutingTableAllAt(
            Seconds(snapshot.first),
            stream);
    }

    // Capture routes immediately before the expected M4 transmission.
    Ptr<OutputStreamWrapper> handoverRoutingStream =
        routingTrace.CreateFileStream(
            "/tmp/umape-two-uav-routing-table-28.27s.txt");

    Ipv4RoutingHelper::PrintRoutingTableAllAt(
        Seconds(28.27),
        handoverRoutingStream);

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

    // Inspect OLSR neighbor and route state during mobility.
    Simulator::Schedule(
        Seconds(26.0),
        &DumpOlsrStateAtTime,
        uav2, rsu2, std::string("26.0s"));

    Simulator::Schedule(
        Seconds(27.0),
        &DumpOlsrStateAtTime,
        uav2, rsu2, std::string("27.0s"));

    Simulator::Schedule(
        Seconds(28.0),
        &DumpOlsrStateAtTime,
        uav2, rsu2, std::string("28.0s"));

    Simulator::Schedule(
        Seconds(28.27),
        &DumpOlsrStateAtTime,
        uav2, rsu2, std::string("28.27s"));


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
