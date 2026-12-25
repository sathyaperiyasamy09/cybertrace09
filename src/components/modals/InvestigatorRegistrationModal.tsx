import React, { useEffect, useState } from 'react';
import { UserCheck } from 'lucide-react';
import type { InvestigatorProfile } from '../../types/cybertrace';
import { validateInvestigatorProfile } from '../../utils/jobHelpers';
import { InlineAlert, ModalShell } from '../ui/BadgesAndControls';

interface InvestigatorRegistrationModalProps {
  open: boolean;
  existingProfile: InvestigatorProfile | null;
  reasonMessage?: string;
  onClose: () => void;
  onSave: (profile: InvestigatorProfile) => void;
}

export function InvestigatorRegistrationModal({
  open,
  existingProfile,
  reasonMessage,
  onClose,
  onSave,
}: InvestigatorRegistrationModalProps) {
  const [fullName, setFullName] = useState(existingProfile?.fullName || '');
  const [station, setStation] = useState(existingProfile?.station || '');
  const [designation, setDesignation] = useState(existingProfile?.designation || '');
  const [district, setDistrict] = useState(existingProfile?.district || '');
  const [email, setEmail] = useState(existingProfile?.email || '');
  const [referenceNumber, setReferenceNumber] = useState(
    existingProfile?.referenceNumber || ''
  );
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setFullName(existingProfile?.fullName || '');
      setStation(existingProfile?.station || '');
      setDesignation(existingProfile?.designation || '');
      setDistrict(existingProfile?.district || '');
      setEmail(existingProfile?.email || '');
      setReferenceNumber(existingProfile?.referenceNumber || '');
      setError(null);
    }
  }, [open, existingProfile]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const candidate: InvestigatorProfile = {
      fullName: fullName.trim(),
      station: station.trim(),
      designation: designation.trim(),
      district: district.trim(),
      email: email.trim() || undefined,
      referenceNumber: referenceNumber.trim(),
      registeredAt: new Date().toISOString(),
    };
    const err = validateInvestigatorProfile(candidate);
    if (err) {
      setError(err);
      return;
    }
    setError(null);
    onSave(candidate);
  };

  return (
    <ModalShell
      open={open}
      title={existingProfile ? 'Update Investigator Profile' : 'Investigator Registration'}
      subtitle="Every investigation job, report, evidence entry, approval, and audit log is attributed to this profile."
      onClose={onClose}
      maxWidth="max-w-xl"
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {reasonMessage && !error && (
          <InlineAlert tone="info" message={reasonMessage} />
        )}
        {error && <InlineAlert tone="error" message={error} />}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div className="sm:col-span-2">
            <label
              htmlFor="inv-full-name"
              className="block text-xs font-medium text-[#263445] mb-1"
            >
              Investigator Full Name *
            </label>
            <input
              id="inv-full-name"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="e.g. Rajesh Deshmukh"
              className="ct-input"
              required
            />
          </div>

          <div>
            <label
              htmlFor="inv-designation"
              className="block text-xs font-medium text-[#263445] mb-1"
            >
              Designation / Rank *
            </label>
            <input
              id="inv-designation"
              type="text"
              value={designation}
              onChange={(e) => setDesignation(e.target.value)}
              placeholder="e.g. Police Inspector"
              className="ct-input"
              required
            />
          </div>

          <div>
            <label
              htmlFor="inv-district"
              className="block text-xs font-medium text-[#263445] mb-1"
            >
              District *
            </label>
            <input
              id="inv-district"
              type="text"
              value={district}
              onChange={(e) => setDistrict(e.target.value)}
              placeholder="e.g. Pune City"
              className="ct-input"
              required
            />
          </div>

          <div className="sm:col-span-2">
            <label
              htmlFor="inv-station"
              className="block text-xs font-medium text-[#263445] mb-1"
            >
              Police Station / Cyber Crime Unit *
            </label>
            <input
              id="inv-station"
              type="text"
              value={station}
              onChange={(e) => setStation(e.target.value)}
              placeholder="e.g. State Cyber Crime Investigation Cell"
              className="ct-input"
              required
            />
          </div>

          <div>
            <label
              htmlFor="inv-ref"
              className="block text-xs font-medium text-[#263445] mb-1"
            >
              Investigation Reference Number *
            </label>
            <input
              id="inv-ref"
              type="text"
              value={referenceNumber}
              onChange={(e) => setReferenceNumber(e.target.value)}
              placeholder="e.g. SCC/2026/INV-014"
              className="ct-input font-mono text-xs"
              required
            />
          </div>

          <div>
            <label
              htmlFor="inv-email"
              className="block text-xs font-medium text-[#263445] mb-1"
            >
              Official Email (optional)
            </label>
            <input
              id="inv-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="officer@police.gov.in"
              className="ct-input"
            />
          </div>
        </div>

        <p className="text-[11px] text-[#697586] pt-1">
          Stored locally in this workspace and attached to backend investigation jobs. You will not be prompted again unless you choose to edit or switch profiles.
        </p>

        <div className="flex items-center justify-end gap-2.5 pt-3 border-t border-[#DCE3EA]">
          <button type="button" onClick={onClose} className="ct-btn-secondary">
            Cancel
          </button>
          <button type="submit" className="ct-btn-primary">
            <UserCheck className="w-4 h-4" aria-hidden="true" />
            {existingProfile ? 'Save Profile Changes' : 'Register Investigator'}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}
