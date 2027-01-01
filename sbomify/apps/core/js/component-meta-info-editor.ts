import Alpine from './alpine-init';
import { getCsrfToken } from './csrf';
import { apiErrorText, isHttpUrl } from './utils';
import type { ContactProfile, ComponentMetaInfo } from './types';
import {
    ComponentEvents,
    dispatchComponentEvent,
    type MetadataLoadedEvent,
    type ContactsUpdatedEvent,
    type MetadataUpdatedEvent,
    type ShowAlertEvent
} from './events';

interface LifecyclePhase {
    value: string;
    label: string;
}

interface KeyValueRow {
    key: string;
    value: string;
}

interface ComponentMetaInfoEditorProps {
    componentId: string;
    teamKey: string;
    metadata: ComponentMetaInfo | null;
    contactProfiles: ContactProfile[];
}

const LIFECYCLE_ORDER = [
    "design",
    "pre-build",
    "build",
    "post-build",
    "operations",
    "discovery",
    "decommission"
];

const formatLifecyclePhase = (phase: string): string => {
    if (phase === 'pre-build') return 'Pre-Build';
    if (phase === 'post-build') return 'Post-Build';
    return phase.charAt(0).toUpperCase() + phase.slice(1);
};

export function registerComponentMetaInfoEditor() {
    Alpine.data('componentMetaInfoEditor', (props: ComponentMetaInfoEditorProps) => ({
        componentId: props.componentId,
        teamKey: props.teamKey,
        metadata: props.metadata || {
            id: '',
            name: '',
            supplier: { name: null, url: [], address: null, contacts: [] },
            authors: [],
            licenses: [],
            lifecycle_phase: null,
            contact_profile_id: null,
            contact_profile: null,
            uses_custom_contact: true,
            // Lifecycle event fields (aligned with Common Lifecycle Enumeration)
            release_date: null,
            end_of_support: null,
            end_of_life: null,
            vcs_url: null,
            custom_metadata: {}
        } as ComponentMetaInfo,
        contactProfiles: props.contactProfiles || [],
        // Edited as rows so a key can be renamed or left blank mid-edit;
        // folded back into metadata.custom_metadata on every change.
        customMetadataRows: [] as KeyValueRow[],
        selectedProfileId: props.metadata?.contact_profile_id || '',
        validationErrors: {
            supplier: {} as Record<string, string>,
            authors: {} as Record<string, string>,
            licenses: {} as Record<string, string>,
            lifecycle_phase: null as string | null,
            vcs_url: null as string | null,
            custom_metadata: null as string | null
        },
        isSaving: false,
        hasUnsavedChanges: false,
        isInitializing: true,
        showUnsavedChangesModal: false,
        originalMetadata: null as string | null,
        boundHandleBeforeUnload: null as ((e: BeforeUnloadEvent) => void) | null,

        lifecyclePhases: LIFECYCLE_ORDER.map(phase => ({
            value: phase,
            label: formatLifecyclePhase(phase)
        })) as LifecyclePhase[],

        get isUsingProfile(): boolean {
            return this.metadata.contact_profile_id !== null && this.metadata.contact_profile_id !== '';
        },

        get selectedProfile(): ContactProfile | null {
            if (!this.metadata.contact_profile_id) return null;
            return this.contactProfiles.find(p => p.id === this.metadata.contact_profile_id) ||
                this.metadata.contact_profile || null;
        },

        get allContactProfiles(): ContactProfile[] {
            const profiles = [...this.contactProfiles];
            // Add unavailable profile if it exists and is not in the list
            if (this.selectedProfile && !profiles.some(p => p.id === this.selectedProfile?.id)) {
                profiles.push(this.selectedProfile);
            }
            return profiles;
        },

        getProfileDisplayText(profile: ContactProfile | null): string {
            if (!profile) return '';
            return profile.name || '';
        },

        getProfileOptionText(profile: ContactProfile): string {
            const isUnavailable = !this.contactProfiles.some(p => p.id === profile.id);
            return isUnavailable ? `${profile.name} (unavailable)` : profile.name;
        },

        get isFormValid(): boolean {
            const hasSupplierErrors = Object.keys(this.validationErrors.supplier).length > 0;
            const hasAuthorErrors = Object.keys(this.validationErrors.authors).length > 0;
            const hasLicenseErrors = Object.keys(this.validationErrors.licenses).length > 0;
            const hasLifecycleErrors = this.validationErrors.lifecycle_phase !== null;
            const hasVcsErrors = this.validationErrors.vcs_url !== null;
            const hasCustomErrors = this.validationErrors.custom_metadata !== null;
            return !hasSupplierErrors && !hasAuthorErrors && !hasLicenseErrors && !hasLifecycleErrors && !hasVcsErrors && !hasCustomErrors;
        },

        init() {
            this.originalMetadata = JSON.stringify(this.metadata);
            this.boundHandleBeforeUnload = this.handleBeforeUnload.bind(this);
            window.addEventListener('beforeunload', this.boundHandleBeforeUnload);

            // Start async loads without blocking Alpine initialization
            this.$nextTick(() => {
                this.loadMetadata();
                this.loadContactProfiles();
            });
        },

        handleBeforeUnload(e: BeforeUnloadEvent) {
            if (this.hasUnsavedChanges) {
                e.preventDefault();
                e.returnValue = '';
            }
        },

        async loadMetadata() {
            try {
                const response = await fetch(`/api/v1/components/${this.componentId}/metadata`);
                if (response.ok) {
                    const data = await response.json();
                    this.metadata = {
                        ...this.metadata,
                        ...data,
                        supplier: data.supplier || { name: null, url: [], address: null, contacts: [] },
                        authors: data.authors || [],
                        licenses: data.licenses || [],
                        custom_metadata: data.custom_metadata || {}
                    };
                    this.customMetadataRows = Object.entries(this.metadata.custom_metadata)
                        .map(([key, value]) => ({ key, value: value as string }));
                    this.selectedProfileId = this.metadata.contact_profile_id || '';
                    this.originalMetadata = JSON.stringify(this.metadata);

                    dispatchComponentEvent<MetadataLoadedEvent>(ComponentEvents.METADATA_LOADED, {
                        metadata: this.metadata,
                        licenses: this.metadata.licenses,
                        supplier: this.metadata.supplier,
                        authors: this.metadata.authors
                    });

                    this.hasUnsavedChanges = false;

                    // Sync authors from profile if needed (after metadata is loaded)
                    // Must be called BEFORE isInitializing is set to false so that
                    // synced authors don't trigger hasUnsavedChanges
                    this.syncAuthorsFromProfile();
                    this.isInitializing = false;
                } else {
                    this.isInitializing = false;
                }
            } catch {
                dispatchComponentEvent<ShowAlertEvent>(ComponentEvents.SHOW_ALERT, {
                    type: 'error',
                    message: 'Failed to load component metadata'
                });
                this.isInitializing = false;
            }
        },

        async loadContactProfiles() {
            if (!this.teamKey) {
                this.contactProfiles = [];
                return;
            }

            try {
                const response = await fetch(`/api/v1/workspaces/${this.teamKey}/contact-profiles`);
                if (response.ok) {
                    const data = await response.json();
                    this.contactProfiles = data || [];

                    // If there's a selected profile from metadata that's not in the list, add it
                    if (this.metadata.contact_profile && !this.contactProfiles.some(p => p.id === this.metadata.contact_profile?.id)) {
                        this.contactProfiles.push(this.metadata.contact_profile);
                    }

                    if (this.metadata.contact_profile_id) {
                        this.selectedProfileId = this.metadata.contact_profile_id;
                        this.syncAuthorsFromProfile();
                    }
                } else if (response.status === 403) {
                    this.contactProfiles = [];
                } else {
                    this.contactProfiles = [];
                }
            } catch {
                this.contactProfiles = [];
            }
        },

        /**
         * Synchronizes authors from the selected profile to component metadata.
         * This ensures components using a profile always have the latest authors from the profile.
         * When a profile is selected, component authors should reflect the profile's current state.
         */
        syncAuthorsFromProfile() {
            if (!this.metadata.contact_profile_id || !this.contactProfiles.length) {
                return;
            }

            const profile = this.contactProfiles.find(p => p.id === this.metadata.contact_profile_id);
            // Check if profile has no authors (handles both undefined/null and empty array)
            if (!profile?.authors?.length) {
                // Profile has no authors, clear component authors
                if (this.metadata.authors?.length) {
                    this.metadata.authors = [];
                    // Only mark as unsaved if not during initial load
                    // During initial load, synced state becomes the baseline
                    if (!this.isInitializing) {
                        this.hasUnsavedChanges = true;
                    } else {
                        // Update originalMetadata during initial load so synced state is baseline
                        this.originalMetadata = JSON.stringify(this.metadata);
                    }
                    this.$nextTick(() => {
                        dispatchComponentEvent<ContactsUpdatedEvent>(ComponentEvents.CONTACTS_UPDATED, {
                            contacts: []
                        });
                    });
                }
                return;
            }

            // Always sync authors from profile to keep them up-to-date
            // Use JSON serialization instead of structuredClone due to DataCloneError
            // with complex author objects. Authors are simple JSON-serializable objects.
            const profileAuthors = JSON.parse(JSON.stringify(profile.authors));

            // Only update if authors have actually changed
            // Handle undefined/null case for metadata.authors
            const currentAuthors = this.metadata.authors ?? [];
            if (JSON.stringify(currentAuthors) !== JSON.stringify(profileAuthors)) {
                this.metadata.authors = profileAuthors;

                // Only mark as unsaved if not during initial load
                // During initial load, synced state becomes the baseline
                if (!this.isInitializing) {
                    this.hasUnsavedChanges = true;
                } else {
                    // Update originalMetadata during initial load so synced state is baseline
                    this.originalMetadata = JSON.stringify(this.metadata);
                }

                // Use $nextTick to ensure component is ready to receive events
                this.$nextTick(() => {
                    dispatchComponentEvent<ContactsUpdatedEvent>(ComponentEvents.CONTACTS_UPDATED, {
                        contacts: this.metadata.authors
                    });
                });
            }
        },

        handleProfileChange() {
            const nextId = this.selectedProfileId || null;
            this.metadata.contact_profile_id = nextId;
            this.metadata.uses_custom_contact = nextId === null;
            this.hasUnsavedChanges = true;

            if (nextId === null) {
                this.metadata.contact_profile = null;
                if (this.metadata.supplier) {
                    this.metadata.supplier.name = null;
                }
                this.metadata.authors = [];
                this.$nextTick(() => {
                    dispatchComponentEvent<ContactsUpdatedEvent>(ComponentEvents.CONTACTS_UPDATED, {
                        contacts: []
                    });
                });
            } else {
                const profile = this.contactProfiles.find(p => p.id === nextId);
                this.metadata.contact_profile = profile || null;
                this.validationErrors.supplier = {};

                if (profile) {
                    // Use JSON serialization instead of structuredClone due to DataCloneError.
                    // Authors are simple objects (name, email, phone) suitable for JSON cloning.
                    const authors = profile.authors ? JSON.parse(JSON.stringify(profile.authors)) : [];
                    this.metadata.authors = authors;
                    this.$nextTick(() => {
                        dispatchComponentEvent<ContactsUpdatedEvent>(ComponentEvents.CONTACTS_UPDATED, {
                            contacts: authors
                        });
                    });
                }
            }
        },

        isValidUrl(url: string): boolean {
            try {
                new URL(url);
                return true;
            } catch {
                return false;
            }
        },

        validateVcsUrl() {
            const url = (this.metadata.vcs_url || '').trim();
            this.validationErrors.vcs_url = url && !isHttpUrl(url)
                ? 'Enter an http:// or https:// URL'
                : null;
        },

        /**
         * Fold the editor rows into metadata.custom_metadata. Fully blank rows are
         * dropped; a value with no key or a repeated key is an error the save
         * button waits on, matching the server's rules.
         */
        syncCustomMetadata() {
            const result: Record<string, string> = Object.create(null);
            let error: string | null = null;
            for (const row of this.customMetadataRows) {
                const key = row.key.trim();
                const value = row.value.trim();
                if (!key && !value) continue;
                if (!key) {
                    error = 'Every value needs a key';
                    break;
                }
                if (key in result) {
                    error = `Duplicate key '${key}'`;
                    break;
                }
                result[key] = value;
            }
            this.validationErrors.custom_metadata = error;
            if (!error) {
                this.metadata.custom_metadata = result;
            }
        },

        isValidEmail(email: string): boolean {
            if (!email) return true;
            const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
            return emailRegex.test(email);
        },

        handleCancel() {
            if (this.hasUnsavedChanges) {
                // Show confirmation modal directly
                this.showUnsavedChangesModal = true;
                return;
            }
            // Use window event for reliable cross-scope communication
            window.dispatchEvent(new CustomEvent('close-metadata-editor'));
        },

        closeUnsavedModal() {
            this.showUnsavedChangesModal = false;
        },

        confirmDiscard() {
            this.showUnsavedChangesModal = false;
            window.dispatchEvent(new CustomEvent('close-metadata-editor'));
        },

        discardChanges() {
            // Use window event for reliable cross-scope communication
            // This ensures the event reaches the wrapper even from nested x-data scopes
            window.dispatchEvent(new CustomEvent('close-metadata-editor'));
        },

        async updateMetaData() {
            if (!this.isFormValid || this.isSaving) return;

            this.isSaving = true;

            try {
                const payload = {
                    supplier: this.metadata.supplier,
                    authors: this.metadata.authors,
                    licenses: this.metadata.licenses,
                    lifecycle_phase: this.metadata.lifecycle_phase,
                    contact_profile_id: this.metadata.contact_profile_id,
                    uses_custom_contact: this.metadata.uses_custom_contact,
                    // Lifecycle event fields (aligned with Common Lifecycle Enumeration)
                    release_date: this.metadata.release_date,
                    end_of_support: this.metadata.end_of_support,
                    end_of_life: this.metadata.end_of_life,
                    vcs_url: (this.metadata.vcs_url || '').trim() || null,
                    custom_metadata: this.metadata.custom_metadata
                };

                const response = await fetch(`/api/v1/components/${this.componentId}/metadata`, {
                    method: 'PATCH',
                    headers: {
                        'X-CSRFToken': getCsrfToken(),
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify(payload)
                });

                if (!response.ok) {
                    const errorData = await response.json().catch(() => ({}));
                    throw new Error(apiErrorText(errorData.detail) || `HTTP ${response.status}`);
                }

                this.hasUnsavedChanges = false;
                this.originalMetadata = JSON.stringify(this.metadata);
                this.$dispatch('metadata-saved');

                dispatchComponentEvent<MetadataUpdatedEvent>(ComponentEvents.METADATA_UPDATED, {
                    componentId: this.componentId
                });
                dispatchComponentEvent<ShowAlertEvent>(ComponentEvents.SHOW_ALERT, {
                    type: 'success',
                    message: 'Metadata saved successfully'
                });
            } catch (error) {
                dispatchComponentEvent<ShowAlertEvent>(ComponentEvents.SHOW_ALERT, {
                    type: 'error',
                    message: error instanceof Error ? error.message : 'Failed to save metadata'
                });
            } finally {
                this.isSaving = false;
            }
        },

        destroy() {
            if (this.boundHandleBeforeUnload) {
                window.removeEventListener('beforeunload', this.boundHandleBeforeUnload);
                this.boundHandleBeforeUnload = null;
            }
        }
    }));
}
