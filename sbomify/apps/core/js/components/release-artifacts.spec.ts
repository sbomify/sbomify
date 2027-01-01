import { beforeEach, describe, expect, mock, test } from 'bun:test';

const mockAlpineData = mock<(name: string, callback: () => unknown) => void>();
const mockPost = mock<(url: string, body: Record<string, string[]>) => Promise<unknown>>();
const mockGet = mock<(url: string) => Promise<unknown>>(() => Promise.resolve({ data: [] }));
const mockShowError = mock<(message: string) => void>();
const mockShowSuccess = mock<(message: string) => void>();

mock.module('alpinejs', () => ({ default: { data: mockAlpineData } }));
mock.module('../utils', () => ({
    default: { get: mockGet, post: mockPost },
    formatDate: (date?: string) => date ?? '',
    parseJsonScript: () => null,
}));
mock.module('../alerts', () => ({ showSuccess: mockShowSuccess, showError: mockShowError }));

const { registerReleaseArtifacts } = await import('./release-artifacts');

interface Available {
    id: string;
    artifact_type: 'sbom' | 'document' | 'remote';
    name: string;
    format?: string;
    created_at: string;
    component: { id: string; name: string };
}

interface Picker {
    availableArtifacts: Available[];
    availableSearch: string;
    availableTypeFilter: string;
    availableSortDirection: string;
    availablePage: number;
    availableTotalPages: number;
    filteredAvailableArtifacts: Available[];
    paginatedAvailableArtifacts: Available[];
    allFilteredSelected: boolean;
    selectedArtifacts: Set<string>;
    getAvailableArtifactFormat(artifact: Available): string;
    selectAllFiltered(): void;
    addSelectedArtifacts(): Promise<void>;
    init(): void;
    $watch(field: string, callback: () => void): void;
}

function available(count: number, type: Available['artifact_type'] = 'sbom'): Available[] {
    return Array.from({ length: count }, (_, i) => ({
        id: `${type}-${i}`,
        artifact_type: type,
        name: `${type} ${String(i).padStart(3, '0')}`,
        format: 'cyclonedx',
        created_at: '2026-01-01T00:00:00Z',
        component: { id: `c${i % 2}`, name: `Component ${i % 2}` },
    }));
}

/** The real component, with a watcher that fires when the test says a field changed. */
function open(artifacts: Available[]): Picker & { changed(field: string): void } {
    mockAlpineData.mockClear();
    registerReleaseArtifacts();
    const factory = mockAlpineData.mock.calls[0]![1] as unknown as (params: Record<string, unknown>) => Picker;
    const watchers: Record<string, () => void> = {};
    const picker = factory({ releaseId: 'rel', productId: 'prod', routes: {} }) as ReturnType<typeof open>;
    picker.$watch = (field, callback) => { watchers[field] = callback; };
    picker.changed = (field) => watchers[field]!();
    picker.init();
    picker.availableArtifacts = artifacts;
    return picker;
}

/** Every artifact in the request is added, except the ids given a reason. */
function answer(refused: Record<string, string> = {}) {
    mockPost.mockImplementation((_url, body) => {
        const ids = Object.values(body).flat();
        return Promise.resolve({
            data: {
                added: ids.filter(id => !(id in refused)),
                errors: ids.filter(id => id in refused).map(id => ({ id, detail: refused[id] })),
            },
        });
    });
}

describe('release artifact picker', () => {
    beforeEach(() => {
        for (const spy of [mockPost, mockGet, mockShowError, mockShowSuccess]) spy.mockClear();
        answer();
    });

    test('shows a page of rows and reaches every row through the pages', () => {
        const picker = open(available(60));

        expect(picker.paginatedAvailableArtifacts).toHaveLength(25);
        expect(picker.availableTotalPages).toBe(3);

        const seen: string[] = [];
        for (picker.availablePage = 1; picker.availablePage <= picker.availableTotalPages; picker.availablePage++) {
            seen.push(...picker.paginatedAvailableArtifacts.map(a => a.id));
        }
        expect(seen).toEqual(picker.filteredAvailableArtifacts.map(a => a.id));
        expect(new Set(seen).size).toBe(60);
    });

    test('search covers every page and goes back to the first', () => {
        const picker = open(available(60));
        picker.availablePage = 3;

        picker.availableSearch = 'sbom 059';
        picker.changed('availableSearch');

        expect(picker.availablePage).toBe(1);
        expect(picker.paginatedAvailableArtifacts.map(a => a.id)).toEqual(['sbom-59']);
    });

    test('filters and sorts once however many bindings read the list', () => {
        const picker = open(available(60));
        const format = picker.getAvailableArtifactFormat;
        let read = 0;
        picker.getAvailableArtifactFormat = (artifact) => { read++; return format.call(picker, artifact); };
        picker.availableSearch = 'cyclonedx';

        for (let binding = 0; binding < 8; binding++) void picker.filteredAvailableArtifacts.length;
        void picker.paginatedAvailableArtifacts;
        void picker.allFilteredSelected;

        expect(read).toBe(60);

        picker.availableSortDirection = 'desc';
        expect(picker.filteredAvailableArtifacts[0]!.id).toBe('sbom-59');
        picker.availableArtifacts = available(2);
        expect(picker.filteredAvailableArtifacts).toHaveLength(2);
    });

    test('select all takes the rows on the other pages too', () => {
        const picker = open([...available(60), ...available(5, 'document')]);
        picker.availableTypeFilter = 'sbom';

        picker.selectAllFiltered();

        expect(picker.selectedArtifacts.size).toBe(60);
        expect(picker.allFilteredSelected).toBe(true);
    });

    test('adds the whole selection in one request', async () => {
        const picker = open([...available(3), ...available(2, 'document'), ...available(1, 'remote')]);
        picker.selectAllFiltered();

        await picker.addSelectedArtifacts();

        expect(mockPost.mock.calls).toEqual([[
            '/api/v1/releases/rel/artifacts/bulk',
            {
                sbom_ids: ['sbom-0', 'sbom-1', 'sbom-2'],
                document_ids: ['document-0', 'document-1'],
                remote_artifact_ids: ['remote-0'],
            },
        ]]);
        expect(mockShowSuccess.mock.calls[0]![0]).toContain('6 artifact(s)');
        expect(mockShowError).not.toHaveBeenCalled();
    });

    test('names what could not be added and why, and counts the rest', async () => {
        answer(Object.fromEntries(available(12).map(a => [a.id, 'Already there'])));
        const picker = open(available(13));
        picker.selectAllFiltered();

        await picker.addSelectedArtifacts();

        expect(mockShowSuccess.mock.calls[0]![0]).toContain('1 artifact(s)');
        const message = mockShowError.mock.calls[0]![0];
        expect(message).toContain('sbom 000: Already there');
        expect(message.match(/Already there/g)).toHaveLength(10);
        expect(message).toContain('and 2 more');
    });

    test('keeps to the size of request the API takes', async () => {
        const picker = open(available(250));
        picker.selectAllFiltered();

        await picker.addSelectedArtifacts();

        expect(mockPost.mock.calls.map(([, body]) => body.sbom_ids!.length)).toEqual([100, 100, 50]);
        expect(new Set(mockPost.mock.calls.flatMap(([, body]) => body.sbom_ids!)).size).toBe(250);
        expect(mockShowSuccess.mock.calls[0]![0]).toContain('250 artifact(s)');
    });

    test('says what was added before a request failed', async () => {
        const picker = open(available(150));
        picker.selectAllFiltered();
        mockPost.mockImplementationOnce((_url, body) => Promise.resolve({ data: { added: body.sbom_ids, errors: [] } }));
        mockPost.mockImplementationOnce(() => Promise.reject({ response: { data: { detail: 'Release not found' } } }));

        await picker.addSelectedArtifacts();

        expect(mockShowSuccess.mock.calls[0]![0]).toContain('100 artifact(s)');
        expect(mockShowError.mock.calls[0]![0]).toContain('Release not found');
    });
});
