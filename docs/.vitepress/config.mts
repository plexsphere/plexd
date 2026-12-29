import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'plexd',
  description: 'Plexsphere Node Agent Documentation',
  base: '/plexd/',

  themeConfig: {
    nav: [
      { text: 'Home', link: '/' },
      { text: 'Guide', link: '/guide/installation' },
      { text: 'How-To', link: '/how-to/bare-metal-installation' },
      { text: 'Reference', link: '/reference/core/cli' },
      { text: 'Internals', link: '/concepts' },
    ],

    sidebar: [
      {
        text: 'Getting Started',
        items: [
          { text: 'Overview', link: '/' },
          { text: 'Installation & Quick Start', link: '/guide/installation' },
          { text: 'Platform Support', link: '/guide/platform-support' },
        ],
      },
      {
        text: 'Guide',
        items: [
          { text: 'Architecture', link: '/guide/architecture' },
          { text: 'Agent Lifecycle', link: '/guide/agent-lifecycle' },
          { text: 'Platform Communication & Mesh', link: '/guide/platform-communication' },
          { text: 'Security & Trust Model', link: '/guide/security' },
          { text: 'Troubleshooting', link: '/guide/troubleshooting' },
        ],
      },
      {
        text: 'How-To Guides',
        items: [
          { text: 'Bare-Metal Installation', link: '/how-to/bare-metal-installation' },
          { text: 'macOS Installation', link: '/how-to/macos-installation' },
          { text: 'Windows Installation', link: '/how-to/windows-installation' },
          { text: 'VM Deployment', link: '/how-to/vm-deployment' },
          { text: 'Kubernetes Deployment', link: '/how-to/kubernetes-deployment' },
          { text: 'Local Node API', link: '/how-to/local-node-api' },
          { text: 'Delivery Modes', link: '/how-to/delivery-modes' },
          { text: 'Custom Hook Scripts', link: '/how-to/custom-hook-scripts' },
          { text: 'Local Endpoint Setup', link: '/how-to/local-endpoint-setup' },
          { text: 'HTTP Proxy', link: '/how-to/http-proxy' },
          { text: 'Cutting a Release', link: '/how-to/cutting-a-release' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'CLI', link: '/reference/core/cli' },
          { text: 'Configuration', link: '/reference/core/configuration' },
          { text: 'Agent Settings', link: '/reference/core/agent-settings' },
          { text: 'Environment Variables', link: '/reference/core/environment-variables' },
          { text: 'Key Storage', link: '/reference/core/key-storage' },
          { text: 'API Endpoints', link: '/reference/core/api-endpoints' },
          { text: 'Node API', link: '/reference/core/nodeapi' },
          {
            text: 'Actions',
            collapsed: true,
            items: [
              { text: 'Remote Actions & Hooks', link: '/reference/actions/remote-actions-hooks' },
              { text: 'Action Authorization', link: '/reference/actions/session-authorization' },
              { text: 'Sandbox Options', link: '/reference/actions/sandbox-options' },
              { text: 'PlexdHook CRD', link: '/reference/actions/plexdhook-crd' },
            ],
          },
          {
            text: 'Deployment',
            collapsed: true,
            items: [
              { text: 'Bare-Metal Packaging', link: '/reference/deployment/bare-metal-packaging' },
              { text: 'Cloud-Init', link: '/reference/deployment/cloud-init-deployment' },
              { text: 'Kubernetes DaemonSet', link: '/reference/deployment/kubernetes-deployment' },
              { text: 'Dockerfile', link: '/reference/deployment/dockerfile' },
            ],
          },
        ],
      },
      {
        text: 'Internals',
        items: [
          { text: 'Agent Internals', link: '/concepts' },
          {
            text: 'Core',
            collapsed: true,
            items: [
              { text: 'Control Plane Client', link: '/reference/core/control-plane-client' },
              { text: 'API Types', link: '/reference/core/api-types' },
              { text: 'Event Verification', link: '/reference/core/event-verification' },
              { text: 'Registration', link: '/reference/core/registration' },
              { text: 'Reconciliation', link: '/reference/core/reconciliation' },
              { text: 'Heartbeat Service', link: '/reference/core/heartbeat-service' },
            ],
          },
          {
            text: 'Networking',
            collapsed: true,
            items: [
              { text: 'WireGuard Tunnels', link: '/reference/networking/wireguard' },
              { text: 'NAT Traversal (STUN)', link: '/reference/networking/nat-traversal' },
              { text: 'Peer Endpoint Exchange', link: '/reference/networking/peer-endpoint-exchange' },
              { text: 'Network Policy', link: '/reference/networking/network-policy' },
              { text: 'nftables Firewall', link: '/reference/networking/nftables-firewall' },
              { text: 'Host Firewall Guard', link: '/reference/networking/host-firewall' },
              { text: 'Uplink Node', link: '/reference/networking/uplink-node' },
              { text: 'pf & WFP Firewall Controllers', link: '/reference/networking/pf-wfp-firewall' },
              { text: 'Secure Access Tunneling', link: '/reference/networking/secure-access-tunneling' },
              { text: 'Mesh DNS', link: '/reference/networking/mesh-dns' },
              { text: 'Time Server', link: '/reference/networking/time-server' },
            ],
          },
          {
            text: 'Bridge',
            collapsed: true,
            items: [
              { text: 'Bridge Mode', link: '/reference/bridge/bridge-mode' },
              { text: 'NAT Relay', link: '/reference/bridge/nat-relay' },
              { text: 'User Access Integration', link: '/reference/bridge/user-access-integration' },
              { text: 'VPN Providers', link: '/reference/bridge/vpn-providers' },
              { text: 'Public Ingress', link: '/reference/bridge/public-ingress' },
              { text: 'ACME & SNI Routing', link: '/reference/bridge/acme-sni' },
              { text: 'Desktop Relay', link: '/reference/bridge/desktop-relay' },
              { text: 'Site-to-Site VPN', link: '/reference/bridge/site-to-site-vpn' },
              { text: 'Tunnel Providers', link: '/reference/bridge/tunnel-providers' },
              { text: 'Netlink Route Controller', link: '/reference/bridge/netlink-route-controller' },
              { text: 'macOS & Windows Route Controllers', link: '/reference/bridge/route-controllers-macos-windows' },
            ],
          },
          {
            text: 'Desktop Sessions',
            collapsed: true,
            items: [
              { text: 'Desktop Sessions', link: '/reference/desktop/desktop-sessions' },
              { text: 'Video Encoder Decision', link: '/reference/desktop/video-encoder-decision' },
            ],
          },
          {
            text: 'Observability',
            collapsed: true,
            items: [
              { text: 'Metrics Collection', link: '/reference/observability/metrics-collection' },
              { text: 'Log Forwarding', link: '/reference/observability/log-forwarding' },
              { text: 'Audit Forwarding', link: '/reference/observability/audit-forwarding' },
            ],
          },
          { text: 'Integrity Verification', link: '/reference/actions/integrity-verification' },
          {
            text: 'Development',
            collapsed: true,
            items: [
              { text: 'Getting Started', link: '/reference/development/getting-started' },
              { text: 'CI Workflow', link: '/reference/development/ci-workflow' },
              { text: 'Container Workflow', link: '/reference/development/container-workflow' },
              { text: 'Release Workflow', link: '/reference/development/release-workflow' },
              { text: 'Docs Workflow', link: '/reference/development/docs-workflow' },
              { text: 'Diagrams', link: '/reference/development/diagrams' },
              { text: 'E2E Workflow', link: '/reference/development/e2e-workflow' },
              { text: 'Docker E2E Test', link: '/reference/development/docker-e2e-test' },
              { text: 'Kubernetes E2E Test', link: '/reference/development/kubernetes-e2e-test' },
              { text: 'Systemd E2E Test', link: '/reference/development/systemd-e2e-test' },
              { text: 'Desktop E2E Test', link: '/reference/development/desktop-e2e-test' },
              { text: 'Mock API Server', link: '/reference/development/mock-api-server' },
              { text: 'File System Utilities', link: '/reference/development/fsutil' },
              { text: 'Local Endpoint Integration Tests', link: '/reference/development/local-endpoint-integration-tests' },
            ],
          },
        ],
      },
    ],

    socialLinks: [
      { icon: 'github', link: 'https://github.com/plexsphere/plexd' },
      { icon: { svg: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/></svg>' }, link: 'https://deepwiki.com/plexsphere/plexd' },
    ],

    search: {
      provider: 'local',
    },

    outline: {
      level: [2, 3],
    },
  },
})
