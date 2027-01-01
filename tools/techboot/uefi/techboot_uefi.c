#include <efi.h>
#include <efilib.h>

#define MAX_OPTIONS 128

typedef struct {
    UINT16 number;
    UINT32 attributes;
    CHAR16 *description;
    EFI_DEVICE_PATH *device_path;
    UINT16 device_path_length;
} TECHBOOT_OPTION;

static TECHBOOT_OPTION gOptions[MAX_OPTIONS];
static UINTN gOptionCount = 0;

static VOID clear_screen(EFI_SYSTEM_TABLE *st) {
    st->ConOut->ClearScreen(st->ConOut);
}

static VOID print_at(EFI_SYSTEM_TABLE *st, UINTN column, UINTN row, CHAR16 *text) {
    st->ConOut->SetCursorPosition(st->ConOut, column, row);
    st->ConOut->OutputString(st->ConOut, text);
}

static BOOLEAN read_variable(CHAR16 *name, EFI_GUID *guid, VOID **data, UINTN *size) {
    EFI_STATUS status;
    UINTN required = 0;
    status = uefi_call_wrapper(RT->GetVariable, 5, name, guid, NULL, &required, NULL);
    if (status != EFI_BUFFER_TOO_SMALL || required == 0) return FALSE;
    if (uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData, required, data) != EFI_SUCCESS) return FALSE;
    *size = required;
    status = uefi_call_wrapper(RT->GetVariable, 5, name, guid, NULL, size, *data);
    if (EFI_ERROR(status)) {
        uefi_call_wrapper(BS->FreePool, 1, *data);
        *data = NULL;
        return FALSE;
    }
    return TRUE;
}

static VOID discover_options(VOID) {
    EFI_GUID global = EFI_GLOBAL_VARIABLE;
    VOID *order_data = NULL;
    UINTN order_size = 0;
    if (!read_variable(L"BootOrder", &global, &order_data, &order_size)) return;
    UINTN count = order_size / sizeof(UINT16);
    UINT16 *order = (UINT16 *)order_data;

    for (UINTN i = 0; i < count && gOptionCount < MAX_OPTIONS; ++i) {
        CHAR16 variable_name[16];
        SPrint(variable_name, sizeof(variable_name), L"Boot%04x", order[i]);
        VOID *raw = NULL;
        UINTN raw_size = 0;
        if (!read_variable(variable_name, &global, &raw, &raw_size)) continue;
        if (raw_size < 8) { uefi_call_wrapper(BS->FreePool, 1, raw); continue; }

        UINT8 *bytes = (UINT8 *)raw;
        UINT32 attributes = *(UINT32 *)bytes;
        UINT16 path_length = *(UINT16 *)(bytes + 4);
        CHAR16 *description = (CHAR16 *)(bytes + 6);
        UINTN desc_bytes = 0;
        while (6 + desc_bytes + sizeof(CHAR16) <= raw_size &&
               description[desc_bytes / sizeof(CHAR16)] != 0)
            desc_bytes += sizeof(CHAR16);
        UINTN path_offset = 6 + desc_bytes + sizeof(CHAR16);
        if (!(attributes & LOAD_OPTION_ACTIVE) || path_offset + path_length > raw_size || path_length == 0) {
            uefi_call_wrapper(BS->FreePool, 1, raw);
            continue;
        }

        UINTN desc_chars = desc_bytes / sizeof(CHAR16);
        CHAR16 *name_copy = NULL;
        EFI_DEVICE_PATH *path_copy = NULL;
        if (uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData, (desc_chars + 1) * sizeof(CHAR16), (VOID **)&name_copy) != EFI_SUCCESS ||
            uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData, path_length, (VOID **)&path_copy) != EFI_SUCCESS) {
            if (name_copy) uefi_call_wrapper(BS->FreePool, 1, name_copy);
            if (path_copy) uefi_call_wrapper(BS->FreePool, 1, path_copy);
            uefi_call_wrapper(BS->FreePool, 1, raw);
            continue;
        }
        CopyMem(name_copy, description, desc_bytes);
        name_copy[desc_chars] = 0;
        CopyMem(path_copy, bytes + path_offset, path_length);
        gOptions[gOptionCount].number = order[i];
        gOptions[gOptionCount].attributes = attributes;
        gOptions[gOptionCount].description = name_copy;
        gOptions[gOptionCount].device_path = path_copy;
        gOptions[gOptionCount].device_path_length = path_length;
        ++gOptionCount;
        uefi_call_wrapper(BS->FreePool, 1, raw);
    }
    uefi_call_wrapper(BS->FreePool, 1, order_data);
}

static EFI_STATUS boot_option(EFI_HANDLE image, TECHBOOT_OPTION *option) {
    EFI_HANDLE child = NULL;
    EFI_STATUS status = uefi_call_wrapper(BS->LoadImage, 6, TRUE, image,
        option->device_path, NULL, 0, &child);
    if (EFI_ERROR(status)) return status;
    status = uefi_call_wrapper(BS->StartImage, 3, child, NULL, NULL);
    uefi_call_wrapper(BS->UnloadImage, 1, child);
    return status;
}

static VOID draw_menu(EFI_SYSTEM_TABLE *st, UINTN selected) {
    clear_screen(st);
    print_at(st, 2, 1, L"techBoot");
    print_at(st, 2, 3, L"Choose an operating system");
    print_at(st, 2, 5, L"UEFI native mode  |  Up/Down: select  Enter: boot  Esc: firmware");
    for (UINTN i = 0; i < gOptionCount; ++i) {
        CHAR16 line[256];
        SPrint(line, sizeof(line), L"%s %s", i == selected ? L">" : L" ", gOptions[i].description);
        print_at(st, 4, 7 + i, line);
    }
    print_at(st, 2, 9 + gOptionCount, L"Existing firmware boot entries are read only. techBoot does not rewrite BootOrder.");
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    InitializeLib(image, st);
    st->ConOut->EnableCursor(st->ConOut, FALSE);
    discover_options();
    if (gOptionCount == 0) {
        clear_screen(st);
        print_at(st, 2, 2, L"techBoot could not find active UEFI boot entries.");
        print_at(st, 2, 4, L"Press any key to return to firmware.");
        EFI_INPUT_KEY key;
        uefi_call_wrapper(st->ConIn->ReadKeyStroke, 2, st->ConIn, &key);
        return EFI_NOT_FOUND;
    }

    UINTN selected = 0;
    for (;;) {
        draw_menu(st, selected);
        EFI_INPUT_KEY key;
        if (EFI_ERROR(uefi_call_wrapper(st->ConIn->ReadKeyStroke, 2, st->ConIn, &key))) continue;
        if (key.ScanCode == SCAN_UP) selected = selected == 0 ? gOptionCount - 1 : selected - 1;
        else if (key.ScanCode == SCAN_DOWN) selected = (selected + 1) % gOptionCount;
        else if (key.UnicodeChar == CHAR_CARRIAGE_RETURN) {
            clear_screen(st);
            print_at(st, 2, 2, L"Starting selected operating system...");
            EFI_STATUS status = boot_option(image, &gOptions[selected]);
            clear_screen(st);
            print_at(st, 2, 2, L"The selected boot entry returned to techBoot.");
            print_at(st, 2, 4, L"Press any key to return to the menu.");
            uefi_call_wrapper(st->ConIn->ReadKeyStroke, 2, st->ConIn, &key);
            if (EFI_ERROR(status)) continue;
        } else if (key.ScanCode == SCAN_ESC) {
            break;
        }
    }

    for (UINTN i = 0; i < gOptionCount; ++i) {
        uefi_call_wrapper(BS->FreePool, 1, gOptions[i].description);
        uefi_call_wrapper(BS->FreePool, 1, gOptions[i].device_path);
    }
    st->ConOut->EnableCursor(st->ConOut, TRUE);
    return EFI_SUCCESS;
}
