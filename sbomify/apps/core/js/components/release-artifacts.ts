import Alpine from 'alpinejs';
import { artifactLink, type ArtifactRoutes } from './artifact-links';
import { mediaTypeLabel } from './media-types';
import $axios, { formatDate as sharedFormatDate, parseJsonScript } from '../utils';
import { showError, showSuccess } from '../alerts';

interface SBOMData {
    bom_type?: string;
    id: string;
    name: string;
    format?: string;
    format_version?: string;
    version?: string;
    created_at?: string;
    component?: { id: string; name: string };
}

interface DocumentData {
    id: string;
    name: string;
    document_type?: string;
    version?: string;
    created_at?: string;
    component?: { id: string; name: string };
}

/** What has happened upstream to a pinned remote artifact, worst first, as the TEA subscriptions API reports it. */
interface RemoteFinding {
    key: string;
    label: string;
    tone: string;
}

/** A remote artifact a release pins, from the TEA subscriptions API. */
interface RemotePin {
    id: string;
    name: string;
    component_id: string;
    component_name: string;
    remote_release: string;
    media_types: string[];
    created_at: string;
    finding_details: RemoteFinding[];
}

interface Artifact {
    id: string;
    name?: string;
    type?: string;
    artifact_type?: string;
    artifact_name?: string;
    sbom_id?: string;
    document_id?: string;
    sbom_format?: string;
    sbom_format_version?: string;
    sbom_version?: string;
    bom_type?: string;
    document_type?: string;
    document_version?: string;
    component_id?: string;
    component_name?: string;
    file_size?: number;
    created_at?: string;
    download_url?: string;
    sbom?: SBOMData | null;
    document?: DocumentData | null;
    remote_findings?: RemoteFinding[];
    remote_release?: string;
    media_types?: string[];
}

interface AvailableArtifact {
    id: string;
    artifact_type: 'sbom' | 'document' | 'remote';
    name: string;
    version?: string;
    format?: string;
    format_version?: string;
    bom_type?: string;
    document_type?: string;
    created_at: string;
    component?: {
        id: string;
        name: string;
        component_type?: string;
    };
}

interface ArtifactVulnerabilities {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    // Closed by a VEX: never part of the counts above, shown beside them.
    suppressed?: number;
    scanned_nothing: boolean;
    url: string;
}

/** What the API did with each artifact of one request. */
interface AddedArtifacts {
    added: string[];
    errors: { id: string; detail: string }[];
}

interface ReleaseArtifactsParams {
    routes: ArtifactRoutes;
    releaseId: string;
    productId: string;
    initialArtifacts?: Artifact[];
    canEdit?: boolean;
    isLatest?: boolean;
    vulnerabilitiesScriptId?: string;
}

// Remote pins have their own routes, so the release artifact API keeps its shapes.
const REMOTE_PINS = '/api/v1/tea-subscriptions/releases';

// The most artifacts the API adds to a release in one request.
const MAX_ARTIFACTS_PER_REQUEST = 100;

// How many failures a message spells out before it only counts them.
const MAX_ERRORS_SHOWN = 10;

function formatSbomDisplay(format?: string, version?: string): string {
    const normalizedFormat = format || 'unknown';
    const formatDisplay = normalizedFormat === 'cyclonedx' ? 'CycloneDX' : normalizedFormat.toUpperCase();
    return `${formatDisplay} ${version || ''}`.trim();
}

export function registerReleaseArtifacts() {
    Alpine.data('releaseArtifacts', ({
        releaseId,
        productId,
        initialArtifacts = [],
        routes,
        canEdit = true,
        isLatest = false,
        vulnerabilitiesScriptId = ''
    }: ReleaseArtifactsParams) => {
        // The picker's list and what it was made from. Every binding on the picker
        // reads it, so it is filtered and sorted once per change, not per binding.
        let picker: { from: unknown[]; rows: AvailableArtifact[] } = { from: [], rows: [] };

        return {
            artifacts: initialArtifacts as Artifact[],
            availableArtifacts: [] as AvailableArtifact[],
            selectedArtifacts: new Set<string>(),
            isLoading: false,
            isLoadingAvailable: false,
            isSubmitting: false,
            showAddModal: false,
            showDeleteModal: false,
            deleteTarget: null as Artifact | null,
            releaseId,
            productId,
            canEdit,
            isLatest,
            // Each SBOM's own scan counts, rendered by the server with the page.
            vulnerabilities: (vulnerabilitiesScriptId
                ? parseJsonScript<Record<string, ArtifactVulnerabilities | null>>(vulnerabilitiesScriptId)
                : null) ?? {},

            // Main table filters
            search: '',
            typeFilter: '',
            componentFilter: '',
            currentPage: 1,
            pageSize: 25,
            pageSizeOptions: [10, 25, 50, 100],

            // Main table sorting
            sortColumn: 'name' as 'type' | 'name' | 'component' | 'format' | 'version' | 'created_at',
            sortDirection: 'asc' as 'asc' | 'desc',

            // Modal filters
            availableSearch: '',
            availableTypeFilter: '',
            availableComponentFilter: '',

            // Modal sorting
            availableSortColumn: 'name' as 'type' | 'name' | 'component' | 'format' | 'version' | 'created',
            availableSortDirection: 'asc' as 'asc' | 'desc',

            // Modal paging. The filters, the counts and the selection cover every page.
            availablePage: 1,
            availablePageSize: 25,

            init() {
                for (const field of ['availableSearch', 'availableTypeFilter', 'availableComponentFilter',
                    'availableSortColumn', 'availableSortDirection']) {
                    this.$watch(field, () => { this.availablePage = 1; });
                }
                if (initialArtifacts.length === 0) {
                    this.loadArtifacts();
                }
            },

            /** The artifact's scan counts: undefined when it is not a scannable SBOM, null when never scanned. */
            getArtifactVulnerabilities(artifact: Artifact): ArtifactVulnerabilities | null | undefined {
                const sbomId = artifact.sbom_id || artifact.sbom?.id;
                if (!sbomId || !(sbomId in this.vulnerabilities)) return undefined;
                return this.vulnerabilities[sbomId];
            },

            async loadArtifacts() {
                this.isLoading = true;
                try {
                    // page_size=-1 returns every row. The table filters, sorts
                    // and paginates client-side, so a server page would silently
                    // hide artifacts and make the pager report wrong totals.
                    const response = await $axios.get(
                        `/api/v1/releases/${this.releaseId}/artifacts?mode=existing&page_size=-1`
                    );
                    const artifactsData = Array.isArray(response.data) ? response.data : response.data.items || [];
                    this.artifacts = [...artifactsData, ...(await this.loadRemotePins())];
                } catch (error) {
                    console.error('Failed to load artifacts:', error);
                    showError('Failed to load artifacts');
                } finally {
                    this.isLoading = false;
                }
            },

            /**
             * Remote artifacts the release pins from TEA subscriptions. They live on their own
             * routes so the release artifact API keeps its shapes; a workspace without
             * subscriptions simply has none.
             */
            async loadRemotePins(): Promise<Artifact[]> {
                try {
                    const response = await $axios.get(`${REMOTE_PINS}/${this.releaseId}/pins`);
                    return (response.data as RemotePin[]).map((pin) => ({
                        id: pin.id,
                        artifact_type: 'remote',
                        artifact_name: pin.name,
                        component_id: pin.component_id,
                        component_name: pin.component_name,
                        created_at: pin.created_at,
                        remote_release: pin.remote_release,
                        media_types: pin.media_types,
                        remote_findings: pin.finding_details,
                    }));
                } catch {
                    return [];
                }
            },

            async loadAvailableArtifacts() {
                this.isLoadingAvailable = true;
                try {
                    const response = await $axios.get(`/api/v1/releases/${this.releaseId}/artifacts?mode=available&page_size=-1`);
                    const data = Array.isArray(response.data) ? response.data : response.data.items || [];
                    let remote: AvailableArtifact[] = [];
                    try {
                        remote = (await $axios.get(`${REMOTE_PINS}/${this.releaseId}/pinnable`)).data;
                    } catch {
                        remote = [];
                    }
                    this.availableArtifacts = [...data, ...remote];
                } catch (error) {
                    console.error('Failed to load available artifacts:', error);
                    showError('Failed to load available artifacts');
                } finally {
                    this.isLoadingAvailable = false;
                }
            },

            // Computed-like getters for main table
            get uniqueComponents(): string[] {
                const components = new Set<string>();
                this.artifacts.forEach((a: Artifact) => {
                    const name = this.getArtifactComponent(a);
                    if (name && name !== '-') components.add(name);
                });
                return Array.from(components).sort();
            },

            get filteredArtifacts(): Artifact[] {
                let filtered = this.artifacts;

                if (this.search.trim()) {
                    const query = this.search.toLowerCase().trim();
                    filtered = filtered.filter((a: Artifact) =>
                        this.getArtifactName(a).toLowerCase().includes(query) ||
                        this.getArtifactComponent(a).toLowerCase().includes(query) ||
                        this.getArtifactFormat(a).toLowerCase().includes(query)
                    );
                }

                if (this.typeFilter) {
                    filtered = filtered.filter((a: Artifact) => {
                        const type = this.getArtifactType(a).toLowerCase();
                        return type === this.typeFilter;
                    });
                }

                if (this.componentFilter) {
                    filtered = filtered.filter((a: Artifact) =>
                        this.getArtifactComponent(a) === this.componentFilter
                    );
                }

                // Apply sorting
                const sortCol = this.sortColumn;
                const sortDir = this.sortDirection === 'asc' ? 1 : -1;
                filtered = [...filtered].sort((a: Artifact, b: Artifact) => {
                    let valA: string | number, valB: string | number;
                    switch (sortCol) {
                        case 'type': valA = this.getArtifactType(a); valB = this.getArtifactType(b); break;
                        case 'name': valA = this.getArtifactName(a).toLowerCase(); valB = this.getArtifactName(b).toLowerCase(); break;
                        case 'component': valA = this.getArtifactComponent(a).toLowerCase(); valB = this.getArtifactComponent(b).toLowerCase(); break;
                        case 'format': valA = this.getArtifactFormat(a).toLowerCase(); valB = this.getArtifactFormat(b).toLowerCase(); break;
                        case 'version': valA = this.getArtifactVersion(a) || ''; valB = this.getArtifactVersion(b) || ''; break;
                        case 'created_at': valA = this.getArtifactDateTimestamp(a); valB = this.getArtifactDateTimestamp(b); break;
                        default: valA = ''; valB = '';
                    }
                    if (valA < valB) return -1 * sortDir;
                    if (valA > valB) return 1 * sortDir;
                    return 0;
                });

                return filtered;
            },

            sort(col: string) {
                if (this.sortColumn === col) {
                    this.sortDirection = this.sortDirection === 'asc' ? 'desc' : 'asc';
                } else {
                    this.sortColumn = col as typeof this.sortColumn;
                    this.sortDirection = 'asc';
                }
                this.currentPage = 1;
            },

            get totalPages(): number {
                return Math.ceil(this.filteredArtifacts.length / this.pageSize);
            },

            get paginatedArtifacts(): Artifact[] {
                const start = (this.currentPage - 1) * this.pageSize;
                const end = start + this.pageSize;
                return this.filteredArtifacts.slice(start, end);
            },

            get totalItems(): number {
                return this.filteredArtifacts.length;
            },

            get startItem(): number {
                return this.filteredArtifacts.length > 0 ? (this.currentPage - 1) * this.pageSize + 1 : 0;
            },

            get endItem(): number {
                return Math.min(this.currentPage * this.pageSize, this.filteredArtifacts.length);
            },

            get visiblePages(): (number | string)[] {
                const pages: (number | string)[] = [];
                const total = this.totalPages;
                const current = this.currentPage;
                if (total <= 7) {
                    for (let i = 1; i <= total; i++) pages.push(i);
                } else {
                    pages.push(1);
                    if (current > 3) pages.push('...');
                    for (let i = Math.max(2, current - 1); i <= Math.min(total - 1, current + 1); i++) {
                        pages.push(i);
                    }
                    if (current < total - 2) pages.push('...');
                    pages.push(total);
                }
                return pages;
            },

            goToPage(page: number) {
                if (page >= 1 && page <= this.totalPages) {
                    this.currentPage = page;
                }
            },

            handlePageSizeChange() {
                this.currentPage = 1;
            },

            // Computed-like getters for available artifacts modal
            get availableUniqueComponents(): string[] {
                const components = new Set<string>();
                this.availableArtifacts.forEach((a: AvailableArtifact) => {
                    if (a.component?.name) components.add(a.component.name);
                });
                return Array.from(components).sort();
            },

            get filteredAvailableArtifacts(): AvailableArtifact[] {
                const from = [this.availableArtifacts, this.availableSearch, this.availableTypeFilter,
                    this.availableComponentFilter, this.availableSortColumn, this.availableSortDirection];
                if (from.some((value, i) => value !== picker.from[i])) {
                    picker = { from, rows: this.filterAvailableArtifacts() };
                }
                return picker.rows;
            },

            get availableTotalPages(): number {
                return Math.ceil(this.filteredAvailableArtifacts.length / this.availablePageSize);
            },

            get paginatedAvailableArtifacts(): AvailableArtifact[] {
                const start = (this.availablePage - 1) * this.availablePageSize;
                return this.filteredAvailableArtifacts.slice(start, start + this.availablePageSize);
            },

            filterAvailableArtifacts(): AvailableArtifact[] {
                let filtered = this.availableArtifacts;

                if (this.availableSearch.trim()) {
                    const query = this.availableSearch.toLowerCase().trim();
                    filtered = filtered.filter((a: AvailableArtifact) =>
                        a.name.toLowerCase().includes(query) ||
                        (a.component?.name || '').toLowerCase().includes(query) ||
                        this.getAvailableArtifactFormat(a).toLowerCase().includes(query)
                    );
                }

                if (this.availableTypeFilter) {
                    filtered = filtered.filter(
                        (a: AvailableArtifact) => this.getAvailableArtifactType(a) === this.availableTypeFilter
                    );
                }

                if (this.availableComponentFilter) {
                    filtered = filtered.filter((a: AvailableArtifact) =>
                        a.component?.name === this.availableComponentFilter
                    );
                }

                // Apply sorting
                const sortColumn = this.availableSortColumn;
                const sortDir = this.availableSortDirection === 'asc' ? 1 : -1;

                filtered = [...filtered].sort((a: AvailableArtifact, b: AvailableArtifact) => {
                    let aVal: string | number = '';
                    let bVal: string | number = '';

                    switch (sortColumn) {
                        case 'type':
                            aVal = this.getAvailableArtifactType(a);
                            bVal = this.getAvailableArtifactType(b);
                            break;
                        case 'name':
                            aVal = a.name.toLowerCase();
                            bVal = b.name.toLowerCase();
                            break;
                        case 'component':
                            aVal = (a.component?.name || '').toLowerCase();
                            bVal = (b.component?.name || '').toLowerCase();
                            break;
                        case 'format':
                            aVal = this.getAvailableArtifactFormat(a).toLowerCase();
                            bVal = this.getAvailableArtifactFormat(b).toLowerCase();
                            break;
                        case 'version':
                            aVal = (a.version || '').toLowerCase();
                            bVal = (b.version || '').toLowerCase();
                            break;
                        case 'created':
                            aVal = a.created_at ? new Date(a.created_at).getTime() : 0;
                            bVal = b.created_at ? new Date(b.created_at).getTime() : 0;
                            break;
                        default:
                            aVal = a.name.toLowerCase();
                            bVal = b.name.toLowerCase();
                    }

                    if (aVal < bVal) return -1 * sortDir;
                    if (aVal > bVal) return 1 * sortDir;
                    return 0;
                });

                return filtered;
            },

            get allFilteredSelected(): boolean {
                return this.filteredAvailableArtifacts.length > 0 &&
                    this.filteredAvailableArtifacts.every((a: AvailableArtifact) => this.selectedArtifacts.has(a.id));
            },

            // Artifact data extraction methods
            isRemote(artifact: Artifact): boolean {
                return artifact.artifact_type === 'remote';
            },

            remoteFindings(artifact: Artifact): RemoteFinding[] {
                return artifact.remote_findings || [];
            },

            getArtifactType(artifact: Artifact): string {
                if (artifact.artifact_type === 'remote') return 'remote';
                if (artifact.sbom || artifact.artifact_type === 'sbom') {
                    // VEX, CBOM and HBOM are stored as SBOM rows with a bom_type;
                    // badge them as themselves so they don't read as duplicate
                    // SBOMs of the component.
                    const bomType = artifact.bom_type || 'sbom';
                    return bomType === 'sbom' ? 'sbom' : bomType;
                }
                if (artifact.document || artifact.artifact_type === 'document') return 'document';
                return artifact.type || 'unknown';
            },

            getArtifactName(artifact: Artifact): string {
                if (artifact.sbom) return artifact.sbom.name;
                if (artifact.document) return artifact.document.name;
                return artifact.artifact_name || artifact.name || 'Unknown';
            },

            getArtifactDate(artifact: Artifact): string {
                let dateStr: string | undefined;
                if (artifact.sbom) dateStr = artifact.sbom.created_at;
                else if (artifact.document) dateStr = artifact.document.created_at;
                else dateStr = artifact.created_at;
                return this.formatDate(dateStr);
            },

            getArtifactDateTimestamp(artifact: Artifact): number {
                let dateStr: string | undefined;
                if (artifact.sbom) dateStr = artifact.sbom.created_at;
                else if (artifact.document) dateStr = artifact.document.created_at;
                else dateStr = artifact.created_at;
                return dateStr ? new Date(dateStr).getTime() : 0;
            },

            getArtifactComponent(artifact: Artifact): string {
                if (artifact.sbom?.component) return artifact.sbom.component.name;
                if (artifact.document?.component) return artifact.document.component.name;
                return artifact.component_name || '-';
            },

            getArtifactFormat(artifact: Artifact): string {
                if (artifact.sbom) {
                    return formatSbomDisplay(artifact.sbom.format, artifact.sbom.format_version);
                }
                if (artifact.document) {
                    const type = artifact.document.document_type || 'unknown';
                    return type.charAt(0).toUpperCase() + type.slice(1);
                }
                if (artifact.artifact_type === 'sbom' && artifact.sbom_format) {
                    return formatSbomDisplay(artifact.sbom_format, artifact.sbom_format_version);
                }
                if (artifact.artifact_type === 'document' && artifact.document_type) {
                    return artifact.document_type.charAt(0).toUpperCase() + artifact.document_type.slice(1);
                }
                if (artifact.artifact_type === 'remote') {
                    return (artifact.media_types || []).filter(Boolean).map(mediaTypeLabel).join(', ') || 'Unknown';
                }
                return 'Unknown';
            },

            getArtifactFormatClass(artifact: Artifact): string {
                const isSbom = artifact.sbom || artifact.artifact_type === 'sbom';
                if (isSbom) {
                    const format = artifact.sbom?.format || artifact.sbom_format || '';
                    const isCycloneDX = format.toLowerCase().includes('cyclonedx');
                    return `tw-sbom-format ${isCycloneDX ? 'tw-sbom-format-cyclonedx' : 'tw-sbom-format-spdx'}`;
                }
                return 'text-text-muted';
            },

            isArtifactTypeSbom(artifact: Artifact): boolean {
                return !!(artifact.sbom || artifact.artifact_type === 'sbom');
            },

            getArtifactVersion(artifact: Artifact): string | null {
                if (artifact.sbom) return artifact.sbom.version || null;
                if (artifact.document) return artifact.document.version || null;
                return artifact.sbom_version || artifact.document_version || artifact.remote_release || null;
            },

            getArtifactUrl(artifact: Artifact): string {
                // A remote artifact lives on another server; its subscription's page links there.
                if (artifact.artifact_type === 'remote') return this.getComponentUrl(artifact);
                if (artifact.document) {
                    return artifactLink(routes, 'document', artifact.document.component?.id, artifact.document.id);
                }
                if (artifact.sbom) {
                    return artifactLink(routes, artifact.sbom.bom_type || artifact.bom_type || 'sbom',
                        artifact.sbom.component?.id, artifact.sbom.id);
                }
                return artifactLink(routes, artifact.artifact_type === 'document' ? 'document' : artifact.bom_type || 'sbom',
                    artifact.component_id, artifact.document_id || artifact.sbom_id);
            },

            getComponentUrl(artifact: Artifact): string {
                let componentId: string | undefined;
                if (artifact.sbom?.component) componentId = artifact.sbom.component.id;
                else if (artifact.document?.component) componentId = artifact.document.component.id;
                else componentId = artifact.component_id;
                if (!componentId) return '#';
                return routes.component.replace('__COMPONENT__', encodeURIComponent(componentId));
            },

            getTypeIcon(type?: string): string {
                if (!type) return 'fas fa-file';
                switch (type.toLowerCase()) {
                    case 'sbom':
                        return 'fas fa-file-code';
                    case 'vex':
                        return 'fas fa-file-contract';
                    case 'cbom':
                        return 'fas fa-key';
                    case 'hbom':
                        return 'fas fa-microchip';
                    case 'document':
                        return 'fas fa-file-alt';
                    case 'remote':
                        return 'fas fa-satellite-dish';
                    default:
                        return 'fas fa-file';
                }
            },

            getArtifactIconClass(artifact: Artifact): string {
                const type = this.getArtifactType(artifact);
                if (type === 'sbom') return 'bg-success/10 text-success';
                if (type === 'vex') return 'bg-info/10 text-info';
                if (type === 'cbom' || type === 'hbom') return 'bg-primary/10 text-primary';
                if (type === 'document') return 'bg-warning/10 text-warning';
                return 'bg-surface text-text-muted';
            },

            getArtifactBadgeClass(artifact: Artifact): string {
                const type = this.getArtifactType(artifact);
                if (type === 'sbom') return 'bg-success/10 text-success border border-success/30';
                if (type === 'vex') return 'bg-info/10 text-info border border-info/30';
                if (type === 'cbom' || type === 'hbom') return 'bg-primary/10 text-primary border border-primary/30';
                if (type === 'document') return 'bg-warning/10 text-warning border border-warning/30';
                return 'bg-surface text-text-muted border border-border';
            },

            // Available artifact methods
            getAvailableArtifactType(artifact: AvailableArtifact): string {
                if (artifact.artifact_type === 'sbom') {
                    // VEX, CBOM and HBOM are SBOM rows carrying a bom_type.
                    // Report each as itself, exactly as getArtifactType does for
                    // the collection above, so one artifact does not read as two
                    // different types on the same page.
                    const bomType = artifact.bom_type || 'sbom';
                    return bomType === 'sbom' ? 'sbom' : bomType;
                }
                return artifact.artifact_type;
            },

            getAvailableTypeIcon(artifact: AvailableArtifact): string {
                return this.getTypeIcon(this.getAvailableArtifactType(artifact));
            },

            getAvailableArtifactIconClass(artifact: AvailableArtifact): string {
                const type = this.getAvailableArtifactType(artifact);
                if (type === 'sbom') return 'bg-success/10 text-success';
                if (type === 'vex') return 'bg-info/10 text-info';
                if (type === 'cbom' || type === 'hbom') return 'bg-primary/10 text-primary';
                if (type === 'document') return 'bg-warning/10 text-warning';
                return 'bg-surface text-text-muted';
            },

            getAvailableArtifactFormat(artifact: AvailableArtifact): string {
                if (artifact.artifact_type === 'sbom' && artifact.format) {
                    return formatSbomDisplay(artifact.format, artifact.format_version);
                }
                if (artifact.artifact_type === 'document' && artifact.document_type) {
                    return artifact.document_type.charAt(0).toUpperCase() + artifact.document_type.slice(1);
                }
                if (artifact.artifact_type === 'remote') {
                    return (artifact.format || '').split(', ').filter(Boolean).map(mediaTypeLabel).join(', ') || 'Unknown';
                }
                return 'Unknown';
            },

            getAvailableArtifactFormatClass(artifact: AvailableArtifact): string {
                if (artifact.artifact_type === 'sbom' && artifact.format) {
                    const isCycloneDX = artifact.format.toLowerCase().includes('cyclonedx');
                    return `tw-sbom-format ${isCycloneDX ? 'tw-sbom-format-cyclonedx' : 'tw-sbom-format-spdx'}`;
                }
                return 'text-text-muted';
            },

            isArtifactSbom(artifact: AvailableArtifact): boolean {
                return artifact.artifact_type === 'sbom';
            },

            getAvailableArtifactUrl(artifact: AvailableArtifact): string {
                if (artifact.artifact_type === 'remote') {
                    return routes.component.replace('__COMPONENT__', encodeURIComponent(artifact.component?.id || ''));
                }
                return artifactLink(routes, artifact.artifact_type === 'document' ? 'document' : artifact.bom_type || 'sbom',
                    artifact.component?.id, artifact.id);
            },

            // Utility methods
            formatDate(dateString?: string): string {
                return sharedFormatDate(dateString);
            },

            truncateText(text: string, maxLength: number): string {
                if (!text || text.length <= maxLength) return text || '';
                return text.substring(0, maxLength - 3) + '...';
            },

            formatFileSize(bytes?: number): string {
                if (!bytes) return '-';
                const units = ['B', 'KB', 'MB', 'GB'];
                let size = bytes;
                let unitIndex = 0;
                while (size >= 1024 && unitIndex < units.length - 1) {
                    size /= 1024;
                    unitIndex++;
                }
                return `${size.toFixed(1)} ${units[unitIndex]}`;
            },

            // Filter handlers
            handleSearch() {
                this.currentPage = 1;
            },

            handleTypeFilter() {
                this.currentPage = 1;
            },

            handleComponentFilter() {
                this.currentPage = 1;
            },

            clearAvailableFilters() {
                this.availableSearch = '';
                this.availableTypeFilter = '';
                this.availableComponentFilter = '';
            },

            setAvailableSort(column: string) {
                if (this.availableSortColumn === column) {
                    this.availableSortDirection = this.availableSortDirection === 'asc' ? 'desc' : 'asc';
                } else {
                    this.availableSortColumn = column as typeof this.availableSortColumn;
                    this.availableSortDirection = 'asc';
                }
            },

            // Modal methods
            openAddModal() {
                this.loadAvailableArtifacts();
                this.selectedArtifacts = new Set();
                this.availableSearch = '';
                this.availableSortColumn = 'name';
                this.availableSortDirection = 'asc';
                this.availableTypeFilter = '';
                this.availableComponentFilter = '';
                this.availablePage = 1;
                this.showAddModal = true;
            },

            closeAddModal() {
                this.showAddModal = false;
                this.selectedArtifacts = new Set();
            },

            // Selection methods
            toggleArtifactSelection(artifactId: string) {
                if (this.selectedArtifacts.has(artifactId)) {
                    this.selectedArtifacts.delete(artifactId);
                } else {
                    this.selectedArtifacts.add(artifactId);
                }
                // Force reactivity
                this.selectedArtifacts = new Set(this.selectedArtifacts);
            },

            isSelected(artifactId: string): boolean {
                return this.selectedArtifacts.has(artifactId);
            },

            selectAllFiltered() {
                this.filteredAvailableArtifacts.forEach((a: AvailableArtifact) => {
                    this.selectedArtifacts.add(a.id);
                });
                this.selectedArtifacts = new Set(this.selectedArtifacts);
            },

            clearSelection() {
                this.selectedArtifacts = new Set();
            },

            toggleAllFiltered(event: Event) {
                const isChecked = (event.target as HTMLInputElement).checked;
                if (isChecked) {
                    this.selectAllFiltered();
                } else {
                    const filteredIds = new Set(this.filteredAvailableArtifacts.map((a: AvailableArtifact) => a.id));
                    this.selectedArtifacts = new Set(
                        Array.from(this.selectedArtifacts).filter(id => !filteredIds.has(id))
                    );
                }
            },

            // CRUD methods
            async addSelectedArtifacts() {
                if (this.selectedArtifacts.size === 0) return;

                this.isSubmitting = true;
                try {
                    const available = new Map(this.availableArtifacts.map((a: AvailableArtifact) => [a.id, a]));
                    const chosen = Array.from(this.selectedArtifacts).flatMap(id => available.get(id) ?? []);
                    let addedCount = 0;
                    const errors: string[] = [];

                    for (let start = 0; start < chosen.length; start += MAX_ARTIFACTS_PER_REQUEST) {
                        const batch = chosen.slice(start, start + MAX_ARTIFACTS_PER_REQUEST);
                        const idsOf = (type: AvailableArtifact['artifact_type']) =>
                            batch.filter(a => a.artifact_type === type).map(a => a.id);
                        try {
                            const { data } = await $axios.post<AddedArtifacts>(
                                `/api/v1/releases/${this.releaseId}/artifacts/bulk`,
                                {
                                    sbom_ids: idsOf('sbom'),
                                    document_ids: idsOf('document'),
                                    remote_artifact_ids: idsOf('remote'),
                                }
                            );
                            addedCount += data.added.length;
                            errors.push(...data.errors.map(e => `${available.get(e.id)?.name ?? e.id}: ${e.detail}`));
                        } catch (err: unknown) {
                            // The answer never came, so the refreshed table is what says how far it got.
                            const axiosErr = err as { response?: { data?: { detail?: string } } };
                            const detail = axiosErr.response?.data?.detail;
                            errors.push(typeof detail === 'string' ? detail : 'The request failed. Check the table before you try again.');
                            break;
                        }
                    }

                    if (addedCount > 0) {
                        showSuccess(`${addedCount} artifact(s) added to release`);
                    }
                    if (errors.length > 0) {
                        const more = errors.length - MAX_ERRORS_SHOWN;
                        const shown = errors.slice(0, MAX_ERRORS_SHOWN).join('\n');
                        showError(`Failed to add some artifacts:\n${shown}${more > 0 ? `\nand ${more} more` : ''}`);
                    }

                    this.closeAddModal();
                    await this.loadArtifacts();
                } catch (error) {
                    console.error('Failed to add artifacts:', error);
                    showError('Failed to add artifacts');
                } finally {
                    this.isSubmitting = false;
                }
            },

            openDeleteModal(artifact: Artifact) {
                this.deleteTarget = artifact;
                this.showDeleteModal = true;
            },

            closeDeleteModal() {
                this.showDeleteModal = false;
                this.deleteTarget = null;
            },

            async confirmRemoveArtifact() {
                if (!this.deleteTarget) return;

                try {
                    const route = this.isRemote(this.deleteTarget)
                        ? `${REMOTE_PINS}/${this.releaseId}/pins/${this.deleteTarget.id}`
                        : `/api/v1/releases/${this.releaseId}/artifacts/${this.deleteTarget.id}`;
                    await $axios.delete(route);
                    showSuccess('Artifact removed from release');
                    this.closeDeleteModal();
                    await this.loadArtifacts();
                } catch (error) {
                    console.error('Failed to remove artifact:', error);
                    showError('Failed to remove artifact');
                }
            }
        };
    });
}
