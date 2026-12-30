#include <jni.h>
#include <android/log.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <frida-core.h>

#define LOG_TAG "D4xtonNative"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)

static void
ensure_frida_init (void)
{
  static gsize once = 0;

  if (g_once_init_enter (&once))
    {
      frida_init ();
      g_once_init_leave (&once, 1);
    }
}

JNIEXPORT jint JNICALL
JNI_OnLoad (JavaVM * vm,
            void * reserved)
{
  ensure_frida_init ();
  return JNI_VERSION_1_6;
}

/* ------------------------------------------------------------------------- */
/* Small JSON helpers                                                         */
/* ------------------------------------------------------------------------- */

static void
json_append_escaped (GString * out,
                     const gchar * value)
{
  if (value == NULL)
    {
      g_string_append (out, "null");
      return;
    }

  const gboolean valid_utf8 = g_utf8_validate (value, -1, NULL);
  const unsigned char * p = (const unsigned char *) value;

  g_string_append_c (out, '"');
  for (; *p != '\0'; p++)
    {
      const unsigned char c = *p;

      switch (c)
        {
          case '"':
            g_string_append (out, "\\\"");
            break;
          case '\\':
            g_string_append (out, "\\\\");
            break;
          case '\b':
            g_string_append (out, "\\b");
            break;
          case '\f':
            g_string_append (out, "\\f");
            break;
          case '\n':
            g_string_append (out, "\\n");
            break;
          case '\r':
            g_string_append (out, "\\r");
            break;
          case '\t':
            g_string_append (out, "\\t");
            break;
          default:
            if (c < 0x20)
              g_string_append_printf (out, "\\u%04x", c);
            else if (c < 0x80 || valid_utf8)
              g_string_append_c (out, (gchar) c);
            else
              g_string_append_c (out, '?');
            break;
        }
    }
  g_string_append_c (out, '"');
}

static gchar *
make_error_json (const gchar * stage,
                 const gchar * message)
{
  GString * out = g_string_new ("{\"ok\":false,\"stage\":");

  json_append_escaped (out, stage != NULL ? stage : "unknown");
  g_string_append (out, ",\"error\":");
  json_append_escaped (out, message != NULL ? message : "Unknown error");
  g_string_append_c (out, '}');

  return g_string_free (out, FALSE);
}

static jbyteArray
to_byte_array (JNIEnv * env,
               const gchar * json)
{
  const gsize length = strlen (json);
  jbyteArray result = (*env)->NewByteArray (env, (jsize) length);

  if (result != NULL && length > 0)
    (*env)->SetByteArrayRegion (env, result, 0, (jsize) length, (const jbyte *) json);

  return result;
}

static jbyteArray
error_result (JNIEnv * env,
              const gchar * stage,
              const gchar * message)
{
  gchar * json = make_error_json (stage, message);
  jbyteArray result = to_byte_array (env, json);
  g_free (json);
  return result;
}

/* ------------------------------------------------------------------------- */
/* Frida remote device connection                                             */
/* ------------------------------------------------------------------------- */

typedef struct
{
  FridaDeviceManager * manager;
  FridaRemoteDeviceOptions * options;
  FridaDevice * device;
} D4xtonConnection;

static void
connection_close (D4xtonConnection * conn)
{
  if (conn->device != NULL)
    {
      g_object_unref (conn->device);
      conn->device = NULL;
    }

  if (conn->manager != NULL)
    {
      frida_device_manager_close_sync (conn->manager, NULL, NULL);
      g_object_unref (conn->manager);
      conn->manager = NULL;
    }

  if (conn->options != NULL)
    {
      g_object_unref (conn->options);
      conn->options = NULL;
    }
}

static gboolean
connection_open (D4xtonConnection * conn,
                 const gchar * address,
                 GError ** error)
{
  memset (conn, 0, sizeof (*conn));

  ensure_frida_init ();

  conn->manager = frida_device_manager_new ();
  conn->options = frida_remote_device_options_new ();

  /* Plain TCP to frida-server on localhost, using its default protocol. */
  conn->device = frida_device_manager_add_remote_device_sync (conn->manager, address, conn->options, NULL, error);
  if (conn->device == NULL)
    {
      connection_close (conn);
      return FALSE;
    }

  return TRUE;
}

/* ------------------------------------------------------------------------- */
/* Application helpers                                                        */
/* ------------------------------------------------------------------------- */

static gint64
application_uid (FridaApplication * app)
{
  GHashTable * params = frida_application_get_parameters (app);
  if (params == NULL)
    return -1;

  GVariant * value = g_hash_table_lookup (params, "uid");
  if (value == NULL)
    return -1;

  if (g_variant_is_of_type (value, G_VARIANT_TYPE_INT32))
    return g_variant_get_int32 (value);
  if (g_variant_is_of_type (value, G_VARIANT_TYPE_UINT32))
    return (gint64) g_variant_get_uint32 (value);
  if (g_variant_is_of_type (value, G_VARIANT_TYPE_INT64))
    return g_variant_get_int64 (value);
  if (g_variant_is_of_type (value, G_VARIANT_TYPE_UINT64))
    return (gint64) g_variant_get_uint64 (value);
  if (g_variant_is_of_type (value, G_VARIANT_TYPE_DOUBLE))
    return (gint64) g_variant_get_double (value);

  return -1;
}

static gboolean
string_equal (gconstpointer a,
              gconstpointer b)
{
  return strcmp ((const char *) a, (const char *) b) == 0;
}

static GHashTable *
enumerate_process_map (FridaDevice * device,
                       GError ** error)
{
  FridaProcessList * list = frida_device_enumerate_processes_sync (device, NULL, NULL, error);
  if (list == NULL)
    return NULL;

  GHashTable * map = g_hash_table_new_full (g_str_hash, string_equal, g_free, NULL);
  const gint count = frida_process_list_size (list);
  for (gint i = 0; i != count; i++)
    {
      FridaProcess * process = frida_process_list_get (list, i);
      if (process == NULL)
        continue;

      const gchar * name = frida_process_get_name (process);
      const guint pid = frida_process_get_pid (process);
      if (name != NULL && pid != 0 && !g_hash_table_contains (map, name))
        g_hash_table_insert (map, g_strdup (name), GUINT_TO_POINTER (pid));

      g_object_unref (process);
    }

  frida_unref (list);

  return map;
}

static guint
find_running_pid (FridaDevice * device,
                  const gchar * identifier)
{
  guint pid = 0;
  GError * error = NULL;

  FridaApplicationList * apps = frida_device_enumerate_applications_sync (device, NULL, NULL, &error);
  if (apps != NULL)
    {
      const gint count = frida_application_list_size (apps);
      for (gint i = 0; i != count; i++)
        {
          FridaApplication * app = frida_application_list_get (apps, i);
          if (app == NULL)
            continue;

          const gchar * app_id = frida_application_get_identifier (app);
          if (app_id != NULL && strcmp (app_id, identifier) == 0)
            {
              pid = frida_application_get_pid (app);
              g_object_unref (app);
              if (pid != 0)
                break;
              continue;
            }

          g_object_unref (app);
        }
      frida_unref (apps);
    }
  g_clear_error (&error);

  if (pid == 0)
    {
      FridaProcessList * processes = frida_device_enumerate_processes_sync (device, NULL, NULL, &error);
      if (processes != NULL)
        {
          guint fallback_pid = 0;
          const gsize id_length = strlen (identifier);
          const gint count = frida_process_list_size (processes);
          for (gint i = 0; i != count; i++)
            {
              FridaProcess * process = frida_process_list_get (processes, i);
              if (process == NULL)
                continue;

              const gchar * name = frida_process_get_name (process);
              if (name != NULL)
                {
                  if (strcmp (name, identifier) == 0)
                    {
                      pid = frida_process_get_pid (process);
                      g_object_unref (process);
                      break;
                    }
                  if (fallback_pid == 0 && g_str_has_prefix (name, identifier) &&
                      name[id_length] == ':' && g_str_has_suffix (name, ":xr"))
                    {
                      /* Oculus VR apps may run their main activity in a ":xr" process. */
                      fallback_pid = frida_process_get_pid (process);
                    }
                }

              g_object_unref (process);
            }

          if (pid == 0)
            pid = fallback_pid;

          frida_unref (processes);
        }
      g_clear_error (&error);
    }

  return pid;
}

/* ------------------------------------------------------------------------- */
/* Agent messages                                                             */
/* ------------------------------------------------------------------------- */

typedef struct
{
  GMutex mutex;
  GCond cond;
  gboolean boot;
  gboolean ready;
  gboolean java_unavailable;
  gboolean java_failed;
  gboolean finished;
} D4xtonReadyWaiter;

static gboolean
message_has_kind (const gchar * message,
                  const gchar * kind)
{
  gchar * compact = g_strdup_printf ("\"kind\":\"%s\"", kind);
  gchar * spaced = g_strdup_printf ("\"kind\": \"%s\"", kind);
  gboolean found = strstr (message, compact) != NULL || strstr (message, spaced) != NULL;

  g_free (compact);
  g_free (spaced);

  return found;
}

static void
on_script_message (FridaScript * script,
                   const gchar * message,
                   GBytes * data,
                   gpointer user_data)
{
  if (message == NULL)
    return;

  if (strstr (message, "\"type\":\"error\"") != NULL || strstr (message, "\"type\": \"error\"") != NULL)
    LOGE ("Agent error: %.900s", message);
  else
    LOGI ("Agent: %.900s", message);

  D4xtonReadyWaiter * waiter = (D4xtonReadyWaiter *) user_data;
  if (waiter == NULL)
    return;

  const gboolean is_boot = message_has_kind (message, "boot");
  const gboolean is_ready = message_has_kind (message, "ready");
  const gboolean is_unavailable = message_has_kind (message, "java-unavailable");
  const gboolean is_failed = message_has_kind (message, "java-failed");
  if (!is_boot && !is_ready && !is_unavailable && !is_failed)
    return;

  g_mutex_lock (&waiter->mutex);
  if (is_boot)
    {
      waiter->boot = TRUE;
    }
  else
    {
      if (is_ready)
        waiter->ready = TRUE;
      else if (is_unavailable)
        waiter->java_unavailable = TRUE;
      else
        waiter->java_failed = TRUE;
      waiter->finished = TRUE;
    }
  g_cond_signal (&waiter->cond);
  g_mutex_unlock (&waiter->mutex);
}

/* ------------------------------------------------------------------------- */
/* JNI: list apps                                                             */
/* ------------------------------------------------------------------------- */

JNIEXPORT jbyteArray JNICALL
Java_com_d4xton_bypass_FridaNative_nativeListApps (JNIEnv * env,
                                                 jclass clazz,
                                                 jstring jaddress)
{
  if (jaddress == NULL)
    return error_result (env, "input", "Server address is missing");

  const gchar * address = (*env)->GetStringUTFChars (env, jaddress, NULL);
  if (address == NULL)
    return error_result (env, "input", "Server address is invalid");

  D4xtonConnection conn;
  memset (&conn, 0, sizeof (conn));

  GError * error = NULL;
  const gchar * stage = "connect";
  gchar * err_stage = NULL;
  gchar * err_msg = NULL;
  GHashTable * processes = NULL;
  FridaApplicationList * apps = NULL;
  GString * out = NULL;

  if (!connection_open (&conn, address, &error))
    goto fail;

  stage = "list";
  processes = enumerate_process_map (conn.device, &error);
  if (processes == NULL)
    goto fail;

  apps = frida_device_enumerate_applications_sync (conn.device, NULL, NULL, &error);
  if (apps == NULL)
    goto fail;

  out = g_string_new ("{\"ok\":true,\"apps\":[");
  {
    gboolean first = TRUE;
    const gint count = frida_application_list_size (apps);

    for (gint i = 0; i != count; i++)
      {
        FridaApplication * app = frida_application_list_get (apps, i);
        if (app == NULL)
          continue;

        const gchar * identifier = frida_application_get_identifier (app);
        if (identifier != NULL)
          {
            const gchar * name = frida_application_get_name (app);
            guint pid = frida_application_get_pid (app);
            if (pid == 0)
              pid = GPOINTER_TO_UINT (g_hash_table_lookup (processes, identifier));
            const gint64 uid = application_uid (app);

            if (!first)
              g_string_append_c (out, ',');
            first = FALSE;

            g_string_append (out, "{\"id\":");
            json_append_escaped (out, identifier);
            g_string_append (out, ",\"name\":");
            json_append_escaped (out, name != NULL ? name : identifier);
            g_string_append_printf (out, ",\"pid\":%u,\"uid\":%" G_GINT64_FORMAT "}", pid, uid);
          }

        g_object_unref (app);
      }
  }
  g_string_append (out, "]}");

  {
    jbyteArray result = to_byte_array (env, out->str);

    g_string_free (out, TRUE);
    out = NULL;

    if (apps != NULL)
      frida_unref (apps);
    if (processes != NULL)
      g_hash_table_unref (processes);
    connection_close (&conn);
    (*env)->ReleaseStringUTFChars (env, jaddress, address);

    return result;
  }

fail:
  err_stage = g_strdup (stage);
  err_msg = g_strdup (error != NULL ? error->message : "Unknown Frida error");
  g_clear_error (&error);

  if (out != NULL)
    g_string_free (out, TRUE);
  if (apps != NULL)
    frida_unref (apps);
  if (processes != NULL)
    g_hash_table_unref (processes);
  connection_close (&conn);
  (*env)->ReleaseStringUTFChars (env, jaddress, address);

  {
    jbyteArray result = error_result (env, err_stage, err_msg);

    g_free (err_stage);
    g_free (err_msg);

    return result;
  }
}

/* ------------------------------------------------------------------------- */
/* JNI: protect a chosen app                                                  */
/* ------------------------------------------------------------------------- */

JNIEXPORT jbyteArray JNICALL
Java_com_d4xton_bypass_FridaNative_nativeProtect (JNIEnv * env,
                                                jclass clazz,
                                                jstring jaddress,
                                                jstring jidentifier,
                                                jbyteArray jagent)
{
  if (jaddress == NULL || jidentifier == NULL || jagent == NULL)
    return error_result (env, "input", "Missing protect arguments");

  const gchar * address = (*env)->GetStringUTFChars (env, jaddress, NULL);
  const gchar * identifier = (*env)->GetStringUTFChars (env, jidentifier, NULL);
  if (address == NULL || identifier == NULL)
    {
      if (address != NULL)
        (*env)->ReleaseStringUTFChars (env, jaddress, address);
      if (identifier != NULL)
        (*env)->ReleaseStringUTFChars (env, jidentifier, identifier);
      return error_result (env, "input", "Invalid protect arguments");
    }

  const jsize agent_length = (*env)->GetArrayLength (env, jagent);
  if (agent_length <= 0)
    {
      (*env)->ReleaseStringUTFChars (env, jaddress, address);
      (*env)->ReleaseStringUTFChars (env, jidentifier, identifier);
      return error_result (env, "input", "Bundled agent is empty");
    }

  jbyte * agent_bytes = (*env)->GetByteArrayElements (env, jagent, NULL);
  if (agent_bytes == NULL)
    {
      (*env)->ReleaseStringUTFChars (env, jaddress, address);
      (*env)->ReleaseStringUTFChars (env, jidentifier, identifier);
      return error_result (env, "input", "Could not read bundled agent");
    }

  gchar * source = g_strndup ((const gchar *) agent_bytes, (gsize) agent_length);
  (*env)->ReleaseByteArrayElements (env, jagent, agent_bytes, JNI_ABORT);

  D4xtonConnection conn;
  memset (&conn, 0, sizeof (conn));

  GError * error = NULL;
  const gchar * stage = "connect";
  gchar * err_stage = NULL;
  gchar * err_msg = NULL;
  FridaSession * session = NULL;
  FridaScript * script = NULL;
  guint pid = 0;
  gboolean spawned = FALSE;
  gboolean eternalized = FALSE;
  jbyteArray result = NULL;

  D4xtonReadyWaiter waiter;
  gulong message_handler = 0;
  g_mutex_init (&waiter.mutex);
  g_cond_init (&waiter.cond);
  waiter.boot = FALSE;
  waiter.ready = FALSE;
  waiter.java_unavailable = FALSE;
  waiter.java_failed = FALSE;
  waiter.finished = FALSE;

  if (!connection_open (&conn, address, &error))
    goto fail;

  pid = find_running_pid (conn.device, identifier);
  if (pid == 0)
    {
      stage = "spawn";
      FridaSpawnOptions * spawn_options = frida_spawn_options_new ();
      pid = frida_device_spawn_sync (conn.device, identifier, spawn_options, NULL, &error);
      g_object_unref (spawn_options);

      if (error == NULL && pid == 0)
        error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_FAILED, "Frida returned no PID for the launched app");

      if (error != NULL)
        goto fail;

      spawned = TRUE;
    }

  stage = "attach";
  session = frida_device_attach_sync (conn.device, pid, NULL, NULL, &error);
  if (session == NULL)
    goto fail;

  stage = "script";
  {
    FridaScriptOptions * script_options = frida_script_options_new ();
    frida_script_options_set_name (script_options, "D4xton Bypass Agent");
    frida_script_options_set_runtime (script_options, FRIDA_SCRIPT_RUNTIME_QJS);
    script = frida_session_create_script_sync (session, source, script_options, NULL, &error);
    g_object_unref (script_options);
  }
  if (script == NULL)
    goto fail;

  message_handler = g_signal_connect (script, "message", G_CALLBACK (on_script_message), &waiter);

  stage = "load";
  frida_script_load_sync (script, NULL, &error);
  if (error != NULL)
    goto fail;

  /*
   * Native hooks are installed during script load. For a spawned app, wait
   * briefly for the agent's boot message, then resume the app. The agent
   * does not touch the Java bridge until it gets the "go" message below,
   * because Java.perform() blocks while a spawned app is still gated and the
   * system kills the app for timing out if resume waits for Java hooks.
   */
  if (spawned)
    {
      stage = "boot";
      g_mutex_lock (&waiter.mutex);
      if (!waiter.boot && !waiter.finished)
        {
          const gint64 boot_deadline = g_get_monotonic_time () + 2500 * G_TIME_SPAN_MILLISECOND;
          while (!waiter.boot && !waiter.finished)
            {
              if (!g_cond_wait_until (&waiter.cond, &waiter.mutex, boot_deadline))
                break;
            }
        }
      const gboolean agent_booted = waiter.boot;
      g_mutex_unlock (&waiter.mutex);

      if (agent_booted)
        LOGI ("Agent booted; native hooks installed");
      else
        LOGW ("Agent boot message not seen before resume; continuing");

      stage = "resume";
      frida_device_resume_sync (conn.device, pid, NULL, &error);
      if (error != NULL)
        goto fail;
    }

  /*
   * Now the app is running (or was already running). Tell the agent to start
   * its Java hooks, then wait a little for them to finish.
   */
  stage = "hooks";
  frida_script_post (script, "{\"type\":\"go\"}", NULL);

  stage = "ready";
  g_mutex_lock (&waiter.mutex);
  if (!waiter.finished)
    {
      const gint64 ready_deadline = g_get_monotonic_time () + 8000 * G_TIME_SPAN_MILLISECOND;
      while (!waiter.finished)
        {
          if (!g_cond_wait_until (&waiter.cond, &waiter.mutex, ready_deadline))
            break;
        }
    }
  const gboolean agent_ready = waiter.ready;
  const gboolean java_unavailable = waiter.java_unavailable;
  const gboolean java_failed = waiter.java_failed;
  g_mutex_unlock (&waiter.mutex);

  if (message_handler != 0)
    {
      g_signal_handler_disconnect (script, message_handler);
      message_handler = 0;
    }

  if (agent_ready)
    LOGI ("Agent ready; Java hooks installed");
  else if (java_unavailable)
    LOGW ("Agent reports Java unavailable; continuing with native hooks");
  else if (java_failed)
    LOGW ("Agent Java hooks failed; continuing with native hooks");
  else
    LOGW ("Agent Java hooks timed out; continuing with native hooks");

  /* Make the agent permanent inside the target, then detach. */
  stage = "eternalize";
  frida_script_eternalize_sync (script, NULL, &error);
  if (error != NULL)
    goto fail;
  eternalized = TRUE;

  if (!frida_session_is_detached (session))
    {
      GError * detach_error = NULL;
      frida_session_detach_sync (session, NULL, &detach_error);
      if (detach_error != NULL)
        {
          /* The script is already eternalized, so this is not fatal. */
          LOGW ("Session detach reported: %s", detach_error->message);
          g_error_free (detach_error);
        }
    }

  {
    gchar * json = g_strdup_printf ("{\"ok\":true,\"pid\":%u,\"mode\":\"%s\"}", pid, spawned ? "launched" : "attached");
    result = to_byte_array (env, json);
    g_free (json);
  }

  if (script != NULL)
    g_object_unref (script);
  if (session != NULL)
    g_object_unref (session);
  connection_close (&conn);
  g_free (source);
  (*env)->ReleaseStringUTFChars (env, jaddress, address);
  (*env)->ReleaseStringUTFChars (env, jidentifier, identifier);
  g_mutex_clear (&waiter.mutex);
  g_cond_clear (&waiter.cond);

  return result;

fail:
  if (message_handler != 0 && script != NULL)
    {
      g_signal_handler_disconnect (script, message_handler);
      message_handler = 0;
    }

  err_stage = g_strdup (stage);
  err_msg = g_strdup (error != NULL ? error->message : "Unknown Frida error");
  g_clear_error (&error);

  LOGW ("Protect failed at %s: %s", err_stage, err_msg);

  if (script != NULL)
    {
      if (!eternalized)
        frida_script_unload_sync (script, NULL, NULL);
      g_object_unref (script);
    }

  if (session != NULL)
    {
      if (!frida_session_is_detached (session))
        frida_session_detach_sync (session, NULL, NULL);
      g_object_unref (session);
    }

  if (spawned && pid != 0 && conn.device != NULL)
    {
      /* We started this process; do not leave it suspended or half-configured. */
      GError * kill_error = NULL;
      frida_device_kill_sync (conn.device, pid, NULL, &kill_error);
      g_clear_error (&kill_error);
    }

  connection_close (&conn);

  result = error_result (env, err_stage, err_msg);
  g_free (err_stage);
  g_free (err_msg);
  g_free (source);
  (*env)->ReleaseStringUTFChars (env, jaddress, address);
  (*env)->ReleaseStringUTFChars (env, jidentifier, identifier);
  g_mutex_clear (&waiter.mutex);
  g_cond_clear (&waiter.cond);

  return result;
}
