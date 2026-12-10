import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from '@/App';
import { formatBytes } from '@/lib/format';

describe('Network Firewall Desktop UI', () => {
  it('formats storage sizes accurately', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1024)).toBe('1.0 KB');
    expect(formatBytes(1024 * 1024 * 512)).toBe('512 MB');
  });

  it('renders all 12 navigation sections and main dashboard', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('Enterprise Endpoint Protection Active')).toBeInTheDocument();
    });
    for (const label of [
      'Dashboard',
      'Smart Scan',
      'Antivirus',
      'System Cleanup',
      'Performance',
      'Network Firewall',
      'Connected Devices',
      'Quarantine',
      'Security Reports',
      'Protection Plan',
      'Settings',
      'Help & Support',
    ]) {
      expect(screen.getByRole('button', { name: new RegExp(`^${label}$`, 'i') })).toBeInTheDocument();
    }
  });

  it('navigates to Connected Devices and opens manual Add Device modal', async () => {
    render(<App />);
    await waitFor(() => expect(screen.getByText('Connected Devices')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /Connected Devices/i }));
    await waitFor(() => {
      expect(screen.getByText('Connected Network Devices & Topology')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: /Add Device/i }));
    expect(screen.getByText('Add Network Device Manually')).toBeInTheDocument();
  });

  it('switches immediately between Dark Mode and Light Mode', async () => {
    render(<App />);
    await waitFor(() => {
      expect(document.documentElement.classList.contains('dark')).toBe(true);
    });
    const toggleBtn = screen.getByTitle('Switch between Dark and Light mode');
    fireEvent.click(toggleBtn);
    await waitFor(() => {
      expect(document.documentElement.classList.contains('dark')).toBe(false);
    });
    fireEvent.click(toggleBtn);
    await waitFor(() => {
      expect(document.documentElement.classList.contains('dark')).toBe(true);
    });
  });
});
