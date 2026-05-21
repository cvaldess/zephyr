/* main.c - Application main entry point */

/*
 * Copyright (c) 2024 Nordic Semiconductor ASA
 * Copyright (c) 2015-2016 Intel Corporation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Minimal reproducer for zephyrproject-rtos/zephyr issue #109217:
 *   "Bluetooth: nRF54L15 SW-LL peripheral becomes unresponsive after
 *    ATT_EXCHANGE_MTU_RSP when central is a Windows BLE host"
 *
 * This is the stock samples/bluetooth/peripheral_hr with two additions, each
 * tagged with a "repro #109217" comment:
 *
 *   1. A custom GATT service with one BT_GATT_PERM_*_AUTHEN characteristic, so
 *      the central MUST complete SMP encryption before it can read the value
 *      or enable notifications. This is what forces the Windows ordering
 *      (encrypt -> ATT_EXCHANGE_MTU_REQ) that triggers the bug. iOS/Android
 *      do MTU exchange *before* SMP and are unaffected.
 *
 *   2. SMP fixed-passkey auth callbacks + settings_load(), so the device can
 *      pair with (and restore a bond from) a Windows host. Fixed passkey is
 *      123456.
 *
 * See README.md for build, flash and reproduction steps.
 */

#include <zephyr/device.h>
#include <zephyr/devicetree.h>

#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/services/bas.h>
#include <zephyr/bluetooth/services/hrs.h>

#if defined(CONFIG_SETTINGS)
#include <zephyr/settings/settings.h>
#endif

static bool hrf_ntf_enabled;

static const struct bt_data ad[] = {
	BT_DATA_BYTES(BT_DATA_FLAGS, (BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR)),
	BT_DATA_BYTES(BT_DATA_UUID16_ALL,
		      BT_UUID_16_ENCODE(BT_UUID_HRS_VAL),
		      BT_UUID_16_ENCODE(BT_UUID_BAS_VAL),
		      BT_UUID_16_ENCODE(BT_UUID_DIS_VAL)),
#if defined(CONFIG_BT_EXT_ADV)
	BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME, sizeof(CONFIG_BT_DEVICE_NAME) - 1),
#endif /* CONFIG_BT_EXT_ADV */
};

#if !defined(CONFIG_BT_EXT_ADV)
static const struct bt_data sd[] = {
	BT_DATA(BT_DATA_NAME_COMPLETE, CONFIG_BT_DEVICE_NAME, sizeof(CONFIG_BT_DEVICE_NAME) - 1),
};
#endif /* !CONFIG_BT_EXT_ADV */

/* ---- repro #109217: authenticated GATT service ---------------------------
 * One characteristic with BT_GATT_PERM_READ_AUTHEN, and a CCC descriptor with
 * BT_GATT_PERM_WRITE_AUTHEN. Reading the value or subscribing to notifications
 * (bleak's start_notify writes the CCC) therefore requires an encrypted,
 * authenticated link -- which forces the central to run SMP before any GATT
 * access. UUIDs:
 *   service:        a1b2c3d4-0001-4a5b-8c6d-0123456789ab
 *   characteristic: a1b2c3d4-0002-4a5b-8c6d-0123456789ab  <-- use in bleak
 */
#define REPRO_SVC_UUID \
	BT_UUID_128_ENCODE(0xa1b2c3d4, 0x0001, 0x4a5b, 0x8c6d, 0x0123456789ab)
#define REPRO_CHR_UUID \
	BT_UUID_128_ENCODE(0xa1b2c3d4, 0x0002, 0x4a5b, 0x8c6d, 0x0123456789ab)

static struct bt_uuid_128 repro_svc_uuid = BT_UUID_INIT_128(REPRO_SVC_UUID);
static struct bt_uuid_128 repro_chr_uuid = BT_UUID_INIT_128(REPRO_CHR_UUID);

static uint8_t repro_value;

static ssize_t read_repro(struct bt_conn *conn, const struct bt_gatt_attr *attr,
			  void *buf, uint16_t len, uint16_t offset)
{
	printk("repro: AUTHEN characteristic READ by peer\n");
	return bt_gatt_attr_read(conn, attr, buf, len, offset,
				 &repro_value, sizeof(repro_value));
}

static void repro_ccc_changed(const struct bt_gatt_attr *attr, uint16_t value)
{
	printk("repro: AUTHEN characteristic CCC changed -> notifications %s\n",
	       (value == BT_GATT_CCC_NOTIFY) ? "ENABLED" : "disabled");
}

BT_GATT_SERVICE_DEFINE(repro_svc,
	BT_GATT_PRIMARY_SERVICE(&repro_svc_uuid),
	BT_GATT_CHARACTERISTIC(&repro_chr_uuid.uuid,
			       BT_GATT_CHRC_READ | BT_GATT_CHRC_NOTIFY,
			       BT_GATT_PERM_READ_AUTHEN,
			       read_repro, NULL, &repro_value),
	BT_GATT_CCC(repro_ccc_changed,
		    BT_GATT_PERM_READ | BT_GATT_PERM_WRITE_AUTHEN),
);
/* ---- end repro #109217 service ------------------------------------------ */

enum {
	STATE_CONNECTED,
	STATE_DISCONNECTED,

	STATE_BITS,
};

static ATOMIC_DEFINE(state, STATE_BITS);

static void connected(struct bt_conn *conn, uint8_t err)
{
	if (err) {
		printk("Connection failed, err 0x%02x %s\n", err, bt_hci_err_to_str(err));
	} else {
		printk("Connected\n");

		(void)atomic_set_bit(state, STATE_CONNECTED);
	}
}

static void disconnected(struct bt_conn *conn, uint8_t reason)
{
	printk("Disconnected, reason 0x%02x %s\n", reason, bt_hci_err_to_str(reason));

	(void)atomic_set_bit(state, STATE_DISCONNECTED);
}

/* repro #109217: log every security-level transition. On the failing Windows
 * path this prints "level 2" right before the MTU exchange and then the link
 * goes silent with no further callback for 60 s.
 */
static void security_changed(struct bt_conn *conn, bt_security_t level,
			     enum bt_security_err err)
{
	char addr[BT_ADDR_LE_STR_LEN];

	bt_addr_le_to_str(bt_conn_get_dst(conn), addr, sizeof(addr));
	if (err) {
		printk("repro: security FAILED %s level %u err %d\n", addr, level, err);
	} else {
		printk("repro: security changed %s level %u\n", addr, level);
	}
}

BT_CONN_CB_DEFINE(conn_callbacks) = {
	.connected = connected,
	.disconnected = disconnected,
	.security_changed = security_changed, /* repro #109217 */
};

static void hrs_ntf_changed(bool enabled)
{
	hrf_ntf_enabled = enabled;

	printk("HRS notification status changed: %s\n",
	       enabled ? "enabled" : "disabled");
}

static struct bt_hrs_cb hrs_cb = {
	.ntf_changed = hrs_ntf_changed,
};

/* repro #109217: display the (fixed) passkey so a Windows "Add device" flow
 * can complete passkey-entry pairing. Passkey is always 123456.
 */
static void auth_passkey_display(struct bt_conn *conn, unsigned int passkey)
{
	char addr[BT_ADDR_LE_STR_LEN];

	bt_addr_le_to_str(bt_conn_get_dst(conn), addr, sizeof(addr));
	printk("repro: passkey for %s: %06u\n", addr, passkey);
}

static void auth_cancel(struct bt_conn *conn)
{
	char addr[BT_ADDR_LE_STR_LEN];

	bt_addr_le_to_str(bt_conn_get_dst(conn), addr, sizeof(addr));

	printk("Pairing cancelled: %s\n", addr);
}

static struct bt_conn_auth_cb auth_cb_display = {
	.passkey_display = auth_passkey_display, /* repro #109217 */
	.cancel = auth_cancel,
};

static void bas_notify(void)
{
	uint8_t battery_level = bt_bas_get_battery_level();

	battery_level--;

	if (!battery_level) {
		battery_level = 100U;
	}

	bt_bas_set_battery_level(battery_level);
}

static void hrs_notify(void)
{
	static uint8_t heartrate = 90U;

	/* Heartrate measurements simulation */
	heartrate++;
	if (heartrate == 160U) {
		heartrate = 90U;
	}

	if (hrf_ntf_enabled) {
		bt_hrs_notify(heartrate);
	}
}

int main(void)
{
	int err;

	err = bt_enable(NULL);
	if (err) {
		printk("Bluetooth init failed (err %d)\n", err);
		return 0;
	}

	printk("Bluetooth initialized\n");

#if defined(CONFIG_SETTINGS)
	/* repro #109217: restore a previously stored Windows-host bond. */
	settings_load();
#endif

	bt_conn_auth_cb_register(&auth_cb_display);

#if defined(CONFIG_BT_FIXED_PASSKEY)
	/* repro #109217: advertise a known, fixed passkey (123456). */
	err = bt_passkey_set(123456);
	if (err) {
		printk("repro: bt_passkey_set failed (err %d)\n", err);
	} else {
		printk("repro: fixed passkey set to 123456\n");
	}
#endif

	bt_hrs_cb_register(&hrs_cb);

#if !defined(CONFIG_BT_EXT_ADV)
	printk("Starting Legacy Advertising (connectable and scannable)\n");
	err = bt_le_adv_start(BT_LE_ADV_CONN_FAST_1, ad, ARRAY_SIZE(ad), sd, ARRAY_SIZE(sd));
	if (err) {
		printk("Advertising failed to start (err %d)\n", err);
		return 0;
	}

#else /* CONFIG_BT_EXT_ADV */
	struct bt_le_adv_param adv_param = {
		.id = BT_ID_DEFAULT,
		.sid = 0U,
		.secondary_max_skip = 0U,
		.options = (BT_LE_ADV_OPT_EXT_ADV | BT_LE_ADV_OPT_CONN | BT_LE_ADV_OPT_CODED),
		.interval_min = BT_GAP_ADV_FAST_INT_MIN_2,
		.interval_max = BT_GAP_ADV_FAST_INT_MAX_2,
		.peer = NULL,
	};
	struct bt_le_ext_adv *adv;

	printk("Creating a Coded PHY connectable non-scannable advertising set\n");
	err = bt_le_ext_adv_create(&adv_param, NULL, &adv);
	if (err) {
		printk("Failed to create Coded PHY extended advertising set (err %d)\n", err);

		printk("Creating a non-Coded PHY connectable non-scannable advertising set\n");
		adv_param.options &= ~BT_LE_ADV_OPT_CODED;
		err = bt_le_ext_adv_create(&adv_param, NULL, &adv);
		if (err) {
			printk("Failed to create extended advertising set (err %d)\n", err);
			return 0;
		}
	}

	printk("Setting extended advertising data\n");
	err = bt_le_ext_adv_set_data(adv, ad, ARRAY_SIZE(ad), NULL, 0);
	if (err) {
		printk("Failed to set extended advertising data (err %d)\n", err);
		return 0;
	}

	printk("Starting Extended Advertising (connectable non-scannable)\n");
	err = bt_le_ext_adv_start(adv, BT_LE_EXT_ADV_START_DEFAULT);
	if (err) {
		printk("Failed to start extended advertising set (err %d)\n", err);
		return 0;
	}
#endif /* CONFIG_BT_EXT_ADV */

	printk("Advertising successfully started\n");

	/* Implement notification. */
	while (1) {
		k_sleep(K_SECONDS(1));

		/* Heartrate measurements simulation */
		hrs_notify();

		/* Battery level simulation */
		bas_notify();

		if (atomic_test_and_clear_bit(state, STATE_CONNECTED)) {
			/* Connected callback executed */
		} else if (atomic_test_and_clear_bit(state, STATE_DISCONNECTED)) {
#if !defined(CONFIG_BT_EXT_ADV)
			printk("Starting Legacy Advertising (connectable and scannable)\n");
			err = bt_le_adv_start(BT_LE_ADV_CONN_FAST_1, ad, ARRAY_SIZE(ad), sd,
					      ARRAY_SIZE(sd));
			if (err) {
				printk("Advertising failed to start (err %d)\n", err);
				return 0;
			}

#else /* CONFIG_BT_EXT_ADV */
			printk("Starting Extended Advertising (connectable and non-scannable)\n");
			err = bt_le_ext_adv_start(adv, BT_LE_EXT_ADV_START_DEFAULT);
			if (err) {
				printk("Failed to start extended advertising set (err %d)\n", err);
				return 0;
			}
#endif /* CONFIG_BT_EXT_ADV */
		}
	}

	return 0;
}
