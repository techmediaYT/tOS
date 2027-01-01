#include <efi.h>
#include <efilib.h>

#define MAX_OPTIONS 128
#define MAX_VISIBLE 12

typedef struct {
    UINT16 number;
    UINT32 attributes;
    CHAR16 *description;
    EFI_DEVICE_PATH *device_path;
    UINT16 device_path_length;
} TECHBOOT_OPTION;

static TECHBOOT_OPTION gOptions[MAX_OPTIONS];
static UINTN gOptionCount = 0;
static EFI_GRAPHICS_OUTPUT_PROTOCOL *gGop = NULL;

static EFI_STATUS fill_rect(UINTN x, UINTN y, UINTN width, UINTN height,
                            UINT8 red, UINT8 green, UINT8 blue) {
    if (gGop == NULL || gGop->Mode == NULL || gGop->Mode->Info == NULL)
        return EFI_UNSUPPORTED;
    UINTN screen_w = gGop->Mode->Info->HorizontalResolution;
    UINTN screen_h = gGop->Mode->Info->VerticalResolution;
    if (x >= screen_w || y >= screen_h) return EFI_INVALID_PARAMETER;
    if (width > screen_w - x) width = screen_w - x;
    if (height > screen_h - y) height = screen_h - y;
    if (width == 0 || height == 0) return EFI_INVALID_PARAMETER;
    EFI_GRAPHICS_OUTPUT_BLT_PIXEL pixel;
    pixel.Red = red; pixel.Green = green; pixel.Blue = blue; pixel.Reserved = 0;
    return uefi_call_wrapper(gGop->Blt, 10, gGop, &pixel, EfiBltVideoFill,
                             0, 0, x, y, width, height, 0);
}

static VOID graphics_background(EFI_SYSTEM_TABLE *st) {
    if (gGop == NULL || gGop->Mode == NULL || gGop->Mode->Info == NULL) return;
    UINTN w = gGop->Mode->Info->HorizontalResolution;
    UINTN h = gGop->Mode->Info->VerticalResolution;
    fill_rect(0, 0, w, h, 15, 15, 23);
    fill_rect(0, 0, w, 5, 139, 103, 207);
    fill_rect(64, 54, 4, 4, 202, 177, 255);
    fill_rect(78, 42, 3, 3, 202, 177, 255);
    fill_rect(54, 36, 3, 3, 202, 177, 255);
    fill_rect(62, 24, 34, 34, 190, 160, 255);
    fill_rect(74, 16, 34, 34, 15, 15, 23);
    (void)st;
}

static VOID clear_screen(EFI_SYSTEM_TABLE *st) {
    st->ConOut->ClearScreen(st->ConOut);
    graphics_background(st);
}

static VOID print_at(EFI_SYSTEM_TABLE *st, UINTN column, UINTN row, CHAR16 *text) {
    st->ConOut->SetCursorPosition(st->ConOut, column, row);
    st->ConOut->OutputString(st->ConOut, text);
}

static VOID wait_for_key(EFI_SYSTEM_TABLE *st, EFI_INPUT_KEY *key) {
    UINTN event_index = 0;
    while (EFI_ERROR(uefi_call_wrapper(st->ConIn->ReadKeyStroke, 2, st->ConIn, key)))
        uefi_call_wrapper(BS->WaitForEvent, 3, 1, &st->ConIn->WaitForKey, &event_index);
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
    if ((order_size % sizeof(UINT16)) != 0) {
        uefi_call_wrapper(BS->FreePool, 1, order_data);
        return;
    }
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
        UINT32 attributes = 0;
        UINT16 path_length = 0;
        CopyMem(&attributes, bytes, sizeof(attributes));
        CopyMem(&path_length, bytes + 4, sizeof(path_length));
        CHAR16 *description = (CHAR16 *)(bytes + 6);
        UINTN desc_bytes = 0;
        while (6 + desc_bytes + sizeof(CHAR16) <= raw_size &&
               description[desc_bytes / sizeof(CHAR16)] != 0)
            desc_bytes += sizeof(CHAR16);
        if (6 + desc_bytes + sizeof(CHAR16) > raw_size) {
            uefi_call_wrapper(BS->FreePool, 1, raw);
            continue;
        }
        UINTN path_offset = 6 + desc_bytes + sizeof(CHAR16);
        if (!(attributes & LOAD_OPTION_ACTIVE) || path_length == 0 ||
            path_offset > raw_size || path_length > raw_size - path_offset) {
            uefi_call_wrapper(BS->FreePool, 1, raw);
            continue;
        }

        UINTN desc_chars = desc_bytes / sizeof(CHAR16);
        CHAR16 *name_copy = NULL;
        EFI_DEVICE_PATH *path_copy = NULL;
        if (uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData,
                              (desc_chars + 1) * sizeof(CHAR16),
                              (VOID **)&name_copy) != EFI_SUCCESS ||
            uefi_call_wrapper(BS->AllocatePool, 3, EfiLoaderData,
                              path_length, (VOID **)&path_copy) != EFI_SUCCESS) {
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

static VOID draw_menu(EFI_SYSTEM_TABLE *st, UINTN selected, UINTN first) {
    clear_screen(st);
    print_at(st, 3, 1, L"techBoot");
    print_at(st, 3, 3, L"Choose an operating system");
    print_at(st, 3, 5, L"UP/DOWN  Select     ENTER  Start     ESC  Return to firmware");
    for (UINTN row = 0; row < MAX_VISIBLE && first + row < gOptionCount; ++row) {
        UINTN index = first + row;
        CHAR16 line[256];
        CHAR16 mark[2] = { gOptions[index].description[0], 0 };
        SPrint(line, sizeof(line), L"%s", gOptions[index].description);
        fill_rect(24, 150 + row * 19, 720, 18,
                  index == selected ? 54 : 27,
                  index == selected ? 43 : 27,
                  index == selected ? 76 : 38);
        fill_rect(48, 150 + row * 19, 18, 18, 139, 103, 207);
        st->ConOut->SetAttribute(st->ConOut, index == selected ? 0x5F : 0x07);
        print_at(st, 4, 8 + row, index == selected ? L">" : L" ");
        print_at(st, 6, 8 + row, mark);
        print_at(st, 10, 8 + row, line);
        st->ConOut->SetAttribute(st->ConOut, 0x0F);
    }
    if (gOptionCount > MAX_VISIBLE)
        print_at(st, 3, 8 + MAX_VISIBLE, L"Use UP/DOWN to scroll through all detected entries.");
    print_at(st, 3, 24, L"Read-only firmware discovery  |  Existing BootOrder is preserved");
}

static VOID show_boot_error(EFI_SYSTEM_TABLE *st, EFI_STATUS status) {
    CHAR16 line[128];
    SPrint(line, sizeof(line), L"Firmware returned status: 0x%lx", status);
    clear_screen(st);
    print_at(st, 3, 3, EFI_ERROR(status)
        ? L"The selected boot entry could not be started."
        : L"The selected boot application returned control to techBoot.");
    print_at(st, 3, 5, line);
    print_at(st, 3, 7, L"Press any key to return to the menu.");
    EFI_INPUT_KEY key;
    wait_for_key(st, &key);
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st) {
    InitializeLib(image, st);
    st->ConOut->EnableCursor(st->ConOut, FALSE);
    EFI_GUID gop_guid = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;
    if (EFI_ERROR(uefi_call_wrapper(BS->LocateProtocol, 3, &gop_guid, NULL, (VOID **)&gGop)))
        gGop = NULL;

    discover_options();
    if (gOptionCount == 0) {
        clear_screen(st);
        print_at(st, 3, 3, L"techBoot could not find active UEFI boot entries.");
        print_at(st, 3, 5, L"Press any key to return to firmware.");
        EFI_INPUT_KEY key;
        wait_for_key(st, &key);
        st->ConOut->EnableCursor(st->ConOut, TRUE);
        return EFI_NOT_FOUND;
    }

    UINTN selected = 0;
    for (;;) {
        UINTN first = selected >= MAX_VISIBLE ? selected - MAX_VISIBLE + 1 : 0;
        draw_menu(st, selected, first);
        EFI_INPUT_KEY key;
        wait_for_key(st, &key);
        if (key.ScanCode == SCAN_UP)
            selected = selected == 0 ? gOptionCount - 1 : selected - 1;
        else if (key.ScanCode == SCAN_DOWN)
            selected = (selected + 1) % gOptionCount;
        else if (key.UnicodeChar == CHAR_CARRIAGE_RETURN) {
            clear_screen(st);
            print_at(st, 3, 3, L"Starting selected operating system...");
            EFI_STATUS status = boot_option(image, &gOptions[selected]);
            show_boot_error(st, status);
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
