"""KSC task calls for actions (step 7): list KSC's tasks (the templates, 12/03), copy a template for chosen
devices, start it, read each device's state, delete the copy. The same calls the lab scripts proved (scripts/ksc_scan_test.py,
scripts/ksc_action_test.py; docs/architecture.md, "Actions").

What a copy changes (docs: "Task settings format"); everything else, including the scan or update
settings, stays the template's, which a KSC admin owns:
  - DisplayName                        -> our name, e.g. "soc-lens action #12 (soc-lens: Full scan)"
  - PRTS_TASK_GROUPID = -1, HostList   -> a task for these devices only
  - PRTS_TASK_TARGET_COMPUTERS_TYPE = 0
  - TASKSCH_TYPE = 0, klprts-TaskScheduleSubtype = 0x100 (manual start)
  - TASK_UNIQUE_ID and klprts-TaskStorageId removed (KSC gives the copy its own)
"""

from typing import Any, Protocol

from source_kaspersky.parse import json_safe

# "Host task state attributes" and "Bitmasks of host task states" (KSC 15.1 API docs).
HOST_FIELDS = ["hostname", "hostdn", "state_code", "start_time", "finish_time", "state_descr",
               "completed_percent", "src_event_id"]
PENDING, RUNNING, OK, WARNING, FAILED, SCHEDULED, PAUSED = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40
FINISHED = OK | WARNING | FAILED
ALL_STATES = 0x7F
TASK_NOT_FOUND = 1186  # KSC error "Task #N was not found" (lab finding)


class TaskRunner(Protocol):
    """What the action runner needs from KSC (the real one below, or a fake in tests)."""

    def list_tasks(self) -> list[tuple[str, str]]:
        """Every task in KSC: (task id, name)."""
        ...

    def copy_template(self, template_id: str, name: str, devices: list[tuple[str, str]]) -> int: ...

    def run(self, task_id: int) -> None: ...

    def host_states(self, task_id: int) -> list[dict[str, Any]]: ...

    def delete(self, task_id: int) -> bool:
        """True = deleted, False = it no longer existed."""
        ...


class KscTasks:
    def __init__(self, server):
        from KlAkOAPI.Tasks import KlAkTasks

        self.tasks = KlAkTasks(server)

    def list_tasks(self) -> list[tuple[str, str]]:
        """Tasks.ResetTasksIterator with no filter (all groups, also tasks for chosen devices), as in KSC's own
        sample "Enumerating tasks"; GetNextTask returns one task at a time, empty at the end."""
        iterator = self.tasks.ResetTasksIterator(
            nGroupId=0, bGroupIdSignificant=False, strProductName=None, strVersion=None, strComponentName=None,
            strInstanceId=None, strTaskName=None, bIncludeSupergroups=True).OutPar("strTaskIteratorId")
        found = []
        try:
            while True:
                data = self.tasks.GetNextTask(iterator).OutPar("pTaskData")
                if data is None or len(data) == 0:
                    break
                info = data["TASK_INFO_PARAMS"] if "TASK_INFO_PARAMS" in data else None
                name = info["DisplayName"] if info is not None and "DisplayName" in info else None
                task_id = data["TASK_UNIQUE_ID"] if "TASK_UNIQUE_ID" in data else None
                if task_id is not None and name:
                    found.append((str(task_id), str(name)))
        finally:
            self.tasks.ReleaseTasksIterator(iterator)
        return found

    def copy_template(self, template_id: str, name: str, devices: list[tuple[str, str]]) -> int:
        from KlAkOAPI.Params import KlAkArray, KlAkParams, paramParams

        template = self.tasks.GetTaskData(str(template_id)).RetVal()
        copy = KlAkParams(template)  # deep copy
        if "TASK_UNIQUE_ID" in copy:
            del copy["TASK_UNIQUE_ID"]
        copy["TASKSCH_TYPE"] = 0
        info = copy["TASK_INFO_PARAMS"]
        info["DisplayName"] = name
        info["PRTS_TASK_GROUPID"] = -1
        info["PRTS_TASK_TARGET_COMPUTERS_TYPE"] = 0
        info["klprts-TaskScheduleSubtype"] = 0x100
        for key in ("klprts-TaskScheduleSubtypeEx", ".HstQueryId", "TASK_UNIQUE_ID"):
            if key in info:
                del info[key]
        info.AddArray("HostList", KlAkArray([paramParams({"HostName": device_id, "HostDispName": device_name,
                                                          "Preliminary": False}) for device_id, device_name in devices]))
        copy.AddParams("TASK_INFO_PARAMS", info)
        if "TASK_ADDITIONAL_PARAMS" in copy:
            extra = copy["TASK_ADDITIONAL_PARAMS"]
            if "klprts-TaskStorageId" in extra:
                del extra["klprts-TaskStorageId"]
                copy.AddParams("TASK_ADDITIONAL_PARAMS", extra)
        return int(self.tasks.AddTask(copy).RetVal())

    def run(self, task_id: int) -> None:
        self.tasks.RunTask(str(task_id))

    def host_states(self, task_id: int) -> list[dict[str, Any]]:
        from KlAkOAPI.Params import KlAkArray

        iterator = self.tasks.ResetHostIteratorForTaskStatusEx(
            str(task_id), KlAkArray(HOST_FIELDS), KlAkArray([]), ALL_STATES, 300).OutPar("strHostIteratorId")
        try:
            count = self.tasks.GetHostStatusRecordsCount(iterator).RetVal()
            if not count:
                return []
            block = self.tasks.GetHostStatusRecordRange(iterator, 0, count).OutPar("pParHostStatus")
            for name in block.GetNames():  # the records come in one array; its key isn't documented
                item = block[name]
                if isinstance(item, KlAkArray):
                    return [{k: json_safe(item[i][k]) for k in item[i].GetNames()} for i in range(len(item))]
            return []
        finally:
            self.tasks.ReleaseHostStatusIterator(iterator)

    def delete(self, task_id: int) -> bool:
        from KlAkOAPI.Error import KlAkError

        try:
            self.tasks.DeleteTask(str(task_id))
            return True
        except KlAkError as e:
            if str(TASK_NOT_FOUND) in str(getattr(e, "data", e)):
                return False
            raise
