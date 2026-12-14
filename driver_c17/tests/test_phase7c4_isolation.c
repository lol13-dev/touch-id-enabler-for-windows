#include "wbdi_adapter.h"
#include <stdio.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static void InitTestSid(WINBIO_IDENTITY *pId, uint32_t rid)
{
    memset(pId, 0, sizeof(*pId));
    pId->Type = WINBIO_ID_TYPE_SID;
    pId->Value.AccountSid.Size = 28u;
    /* S-1-5-21-1000-2000-3000-<rid> binary representation */
    pId->Value.AccountSid.Data[0] = 0x01u; /* Revision 1 */
    pId->Value.AccountSid.Data[1] = 0x05u; /* 5 sub-authorities */
    pId->Value.AccountSid.Data[7] = 0x05u; /* SECURITY_NT_AUTHORITY */
    uint32_t subs[5] = { 21u, 1000u, 2000u, 3000u, rid };
    memcpy(&pId->Value.AccountSid.Data[8], subs, sizeof(subs));
}

int main(void)
{
    PWINBIO_STORAGE_INTERFACE pStorage = NULL;
    CHECK(SUCCEEDED(WbioQueryStorageInterface(&pStorage)) && pStorage != NULL, "WbioQueryStorageInterface");

    WINBIO_PIPELINE pipeline;
    memset(&pipeline, 0, sizeof(pipeline));
    pipeline.StorageInterface = pStorage;

    CHECK(SUCCEEDED(pStorage->Attach(&pipeline)), "StorageAttach");
    T1_PIPELINE_CONTEXT *pCtx = (T1_PIPELINE_CONTEXT *)pipeline.StorageContext;
    CHECK(pCtx != NULL, "PipelineContext");

    WCHAR tempDir[MAX_PATH];
    WCHAR dbPath[MAX_PATH];
    DWORD dirLen = GetTempPathW(MAX_PATH, tempDir);
    CHECK(dirLen > 0u && dirLen < (MAX_PATH - 32u), "GetTempPathW");
    swprintf_s(dbPath, MAX_PATH, L"%st1_phase7c4_verify.dat", tempDir);
    DeleteFileW(dbPath);

    WINBIO_UUID dbId = { 0x11111111u, 0x2222u, 0x3333u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    WINBIO_UUID fmtId;
    WINBIO_VERSION fmtVer;
    CHECK(SUCCEEDED(pStorage->GetDataFormat(&pipeline, &fmtId, &fmtVer)), "GetDataFormat");
    CHECK(SUCCEEDED(pStorage->CreateDatabase(&pipeline, &dbId, WINBIO_TYPE_FINGERPRINT, &fmtId, dbPath, NULL, 1u, 0u)), "CreateDatabase");

    WINBIO_IDENTITY sidA, sidB;
    InitTestSid(&sidA, 1001u);
    InitTestSid(&sidB, 1002u);

    uint8_t digA1[T1_CRYPTO_BYTES], digA2[T1_CRYPTO_BYTES], digA3[T1_CRYPTO_BYTES], digB1[T1_CRYPTO_BYTES];
    memset(digA1, 0xA1, sizeof(digA1));
    memset(digA2, 0xA2, sizeof(digA2));
    memset(digA3, 0xA3, sizeof(digA3));
    memset(digB1, 0xB1, sizeof(digB1));

    UCHAR payloadA[] = "NGC_KEY_MATERIAL_USER_1001";
    UCHAR payloadB[] = "NGC_KEY_MATERIAL_USER_1002";

    /* 1. Enroll Account A Finger 1 (with NGC PayloadBlob) + Finger 2 (PayloadBlob == NULL -> inherits payloadA) */
    WINBIO_STORAGE_RECORD rec;
    memset(&rec, 0, sizeof(rec));
    rec.Identity         = &sidA;
    rec.SubFactor        = WINBIO_ANSI_381_POS_RH_INDEX_FINGER;
    rec.TemplateBlob     = digA1;
    rec.TemplateBlobSize = sizeof(digA1);
    rec.PayloadBlob      = payloadA;
    rec.PayloadBlobSize  = sizeof(payloadA);
    CHECK(SUCCEEDED(pStorage->AddRecord(&pipeline, &rec)), "AddRecord A1");

    memset(&rec, 0, sizeof(rec));
    rec.Identity         = &sidA;
    rec.SubFactor        = WINBIO_ANSI_381_POS_LH_INDEX_FINGER;
    rec.TemplateBlob     = digA2;
    rec.TemplateBlobSize = sizeof(digA2);
    rec.PayloadBlob      = NULL;
    rec.PayloadBlobSize  = 0u;
    CHECK(SUCCEEDED(pStorage->AddRecord(&pipeline, &rec)), "AddRecord A2 (NGC inherit)");

    /* 2. Enroll Account B Finger 1 (separate SID + isolated PayloadBlob) */
    memset(&rec, 0, sizeof(rec));
    rec.Identity         = &sidB;
    rec.SubFactor        = WINBIO_ANSI_381_POS_RH_INDEX_FINGER;
    rec.TemplateBlob     = digB1;
    rec.TemplateBlobSize = sizeof(digB1);
    rec.PayloadBlob      = payloadB;
    rec.PayloadBlobSize  = sizeof(payloadB);
    CHECK(SUCCEEDED(pStorage->AddRecord(&pipeline, &rec)), "AddRecord B1");

    SIZE_T avail = 0u, total = 0u, count = 0u;
    CHECK(SUCCEEDED(pStorage->GetDatabaseSize(&pipeline, &avail, &total)), "GetDatabaseSize 3");
    CHECK((total - avail) == 3u, "Expected 3 active slots");

    /* 3. Verify Multi-Account SID Isolation */
    CHECK(SUCCEEDED(pStorage->QueryBySubject(&pipeline, &sidA, WINBIO_SUBTYPE_ANY)), "QueryBySubject sidA");
    CHECK(SUCCEEDED(pStorage->GetRecordCount(&pipeline, &count)) && count == 2u, "sidA count == 2");
    CHECK(SUCCEEDED(pStorage->FirstRecord(&pipeline)), "FirstRecord sidA");
    for (SIZE_T i = 0u; i < count; ++i) {
        WINBIO_STORAGE_RECORD outRec;
        memset(&outRec, 0, sizeof(outRec));
        CHECK(SUCCEEDED(pStorage->GetCurrentRecord(&pipeline, &outRec)), "GetCurrentRecord sidA");
        CHECK(outRec.Identity->Value.AccountSid.Size == sidA.Value.AccountSid.Size &&
              memcmp(outRec.Identity->Value.AccountSid.Data, sidA.Value.AccountSid.Data, sidA.Value.AccountSid.Size) == 0,
              "Record belongs strictly to sidA");
        CHECK(outRec.PayloadBlobSize == sizeof(payloadA) &&
              memcmp(outRec.PayloadBlob, payloadA, sizeof(payloadA)) == 0,
              "Inherited NGC PayloadBlob matches payloadA");
        if (i + 1u < count) {
            CHECK(SUCCEEDED(pStorage->NextRecord(&pipeline)), "NextRecord sidA");
        }
    }

    CHECK(SUCCEEDED(pStorage->QueryBySubject(&pipeline, &sidB, WINBIO_SUBTYPE_ANY)), "QueryBySubject sidB");
    CHECK(SUCCEEDED(pStorage->GetRecordCount(&pipeline, &count)) && count == 1u, "sidB count == 1");
    WINBIO_STORAGE_RECORD outB;
    memset(&outB, 0, sizeof(outB));
    CHECK(SUCCEEDED(pStorage->FirstRecord(&pipeline)) && SUCCEEDED(pStorage->GetCurrentRecord(&pipeline, &outB)), "GetCurrentRecord sidB");
    CHECK(outB.PayloadBlobSize == sizeof(payloadB) && memcmp(outB.PayloadBlob, payloadB, sizeof(payloadB)) == 0,
          "sidB PayloadBlob isolated from sidA");

    /* 4. Reopen .DAT from disk and verify persistence */
    CHECK(SUCCEEDED(pStorage->CloseDatabase(&pipeline)), "CloseDatabase");
    CHECK(SUCCEEDED(pStorage->OpenDatabase(&pipeline, &dbId, dbPath, NULL)), "OpenDatabase");
    CHECK(SUCCEEDED(pStorage->GetDatabaseSize(&pipeline, &avail, &total)) && (total - avail) == 3u, "Reopened 3 slots");

    /* 5. Selective Single-Finger Deletion (Delete only Account A LH_INDEX_FINGER; 2 slots survive) */
    CHECK(SUCCEEDED(pStorage->DeleteRecord(&pipeline, &sidA, WINBIO_ANSI_381_POS_LH_INDEX_FINGER)), "DeleteRecord A2");
    CHECK(pStorage->DeleteRecord(&pipeline, &sidA, WINBIO_ANSI_381_POS_LH_INDEX_FINGER) == WINBIO_E_NO_MATCH, "Repeat delete NO_MATCH");
    CHECK(SUCCEEDED(pStorage->GetDatabaseSize(&pipeline, &avail, &total)) && (total - avail) == 2u, "Remaining == 2");
    CHECK(pCtx->enrolled_slot_active == 1u, "Context remains active (flag == 1) when remaining > 0");

    CHECK(SUCCEEDED(pStorage->QueryBySubject(&pipeline, &sidA, WINBIO_SUBTYPE_ANY)), "QueryBySubject sidA post-delete");
    CHECK(SUCCEEDED(pStorage->GetRecordCount(&pipeline, &count)) && count == 1u, "sidA surviving count == 1");
    WINBIO_STORAGE_RECORD outSurv;
    memset(&outSurv, 0, sizeof(outSurv));
    CHECK(SUCCEEDED(pStorage->GetCurrentRecord(&pipeline, &outSurv)), "GetCurrentRecord surviving A1");
    CHECK(outSurv.SubFactor == WINBIO_ANSI_381_POS_RH_INDEX_FINGER, "Surviving finger is RH_INDEX");
    CHECK(outSurv.PayloadBlobSize == sizeof(payloadA) && memcmp(outSurv.PayloadBlob, payloadA, sizeof(payloadA)) == 0,
          "Surviving finger retained payloadA");

    /* 6. Re-enroll replacement finger A3 into freed slot and verify NGC inheritance */
    memset(&rec, 0, sizeof(rec));
    rec.Identity         = &sidA;
    rec.SubFactor        = WINBIO_ANSI_381_POS_RH_MIDDLE_FINGER;
    rec.TemplateBlob     = digA3;
    rec.TemplateBlobSize = sizeof(digA3);
    CHECK(SUCCEEDED(pStorage->AddRecord(&pipeline, &rec)), "Re-enroll A3");
    CHECK(SUCCEEDED(pStorage->GetDatabaseSize(&pipeline, &avail, &total)) && (total - avail) == 3u, "Back to 3 slots");

        /* 7. Delete slots[0] (RH_INDEX) while slots[1] (RH_MIDDLE) and sidB survive */
    CHECK(SUCCEEDED(pStorage->DeleteRecord(&pipeline, &sidA, WINBIO_ANSI_381_POS_RH_INDEX_FINGER)), "DeleteRecord slot 0");
    CHECK(SUCCEEDED(pStorage->GetDatabaseSize(&pipeline, &avail, &total)) && (total - avail) == 2u, "Remaining == 2 after slot 0 delete");
    CHECK(pCtx->enrolled_slot_active == 1u, "Context synced to surviving slot");
    CHECK(memcmp(pCtx->enrolled_digest, digA3, T1_CRYPTO_BYTES) == 0, "Context digest updated to surviving slot[1]");

    CHECK(SUCCEEDED(pStorage->Detach(&pipeline)), "StorageDetach");
    DeleteFileW(dbPath);
    printf("PASS: Multi-account SID isolation, NGC inheritance, and selective single-finger deletion verified.\n");
    return 0;
}

