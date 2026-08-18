# Copyright (c) 2026 github.com/agrevster.
# This code is licensed under MIT license (see LICENSE.txt for details)
# pyright: basic

import argparse
from io import TextIOWrapper
from pathlib import Path
from typing import Any, Optional, TypedDict, NotRequired
import json
from csv import DictReader, DictWriter

#
# Mitre ATT&CK Navigator types
#


# Used to represent the versions field of a Mitre ATT&CK Layer
class LayerVersion(TypedDict):
    attack: NotRequired[str]
    navigator: str
    layer: NotRequired[str]


# Used to represent a piece of meta data
class Metadata(TypedDict):
    name: str
    value: str


# Used to represent a divider
class Divider(TypedDict):
    # If true, display a horizontal separator in the Metadata tooltip or Link context menu where this object occurs in the list
    divider: bool


# Used to represent a technique
# Converted from: https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md
class Technique(TypedDict):
    techniqueID: str
    tactic: str
    comment: str
    enabled: bool
    color: str
    metadata: list[Metadata | Divider]
    showSubtechniques: bool


# Used to represent a Mitre ATT&CK Layer
# Converted from: https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md
class Layer(TypedDict):
    name: str
    versions: LayerVersion
    domain: str
    techniques: list[Technique]


#
# Atomic Red Team Types
#


# Used to represent an Invoke-AtomicRunner CSV row
class AtomicTestPlaybookCSVRow(TypedDict):
    order: int
    Technique: str
    TestName: str
    InputArgs: str
    Tactic: str
    TimeoutSeconds: NotRequired[str]


#
# Conversion functions
#


#
# Mitre ATT&CK STIX Parser
# Partially created by AI (I got lazy)
#


# Used to represent the output of `create_mitre_mappings`
class MitreMappings(TypedDict):
    tactics: dict[str, MitreMappingTactic]
    techniques: dict[str, MitreMappingTechnique]
    tactics_order: dict[str, int]
    art_techniques: list[str]


class MitreMappingTechnique(TypedDict):
    name: str
    description: str
    url: str
    is_subtechnique: bool
    parent_technique: str
    tactics: list[str]
    platforms: list[str]
    deprecated: bool
    revoked: bool


class MitreMappingTactic(TypedDict):
    name: str
    shortname: str
    description: str
    url: str
    deprecated: bool


def find_mitre_attack_reference(obj: dict) -> Optional[dict]:
    for ref in obj.get("external_references", []):
        if ref["source_name"] == "mitre-attack":
            return ref
    return None


def create_mitre_mappings(
    file: TextIOWrapper, art_index_file: TextIOWrapper
) -> MitreMappings:
    data = json.load(file)["objects"]

    tactics = {}
    techniques = {}
    tactics_order = {}
    art_techniques = []
    stix_id_to_mitre_id = {}

    # id -> attack_id, so subtechniques can resolve their parent's ATT&CK id and tactics can resolve order
    for obj in data:
        if obj["type"] == "attack-pattern":
            ref = find_mitre_attack_reference(obj)
            if ref and ref.get("external_id"):
                stix_id_to_mitre_id[obj["id"]] = ref["external_id"]
        elif obj["type"] == "x-mitre-tactic":
            ref = find_mitre_attack_reference(obj)
            if ref and ref.get("external_id"):
                stix_id_to_mitre_id[obj["id"]] = ref["external_id"]

    parent_of = {}
    for obj in data:
        if (
            obj["type"] == "relationship"
            and obj["relationship_type"] == "subtechnique-of"
        ):
            child = obj["source_ref"]
            parent = obj["target_ref"]
            if child in stix_id_to_mitre_id and parent in stix_id_to_mitre_id:
                parent_of[stix_id_to_mitre_id[child]] = stix_id_to_mitre_id[parent]

    for obj in data:
        if obj["type"] == "x-mitre-tactic":
            ref = find_mitre_attack_reference(obj)

            if not ref or not ref["external_id"]:
                continue

            tactics[ref["external_id"]] = {
                "name": obj["name"],
                "shortname": obj["x_mitre_shortname"],
                "description": obj["description"],
                "url": ref["url"],
                "deprecated": bool(obj.get("x_mitre_deprecated", False)),
            }

        elif obj["type"] == "attack-pattern":
            ref = find_mitre_attack_reference(obj)

            if not ref or not ref["external_id"]:
                continue

            attack_id = ref["external_id"]
            phase_names = [
                p["phase_name"]
                for p in obj.get("kill_chain_phases", [])
                if p["kill_chain_name"] == "mitre-attack"
            ]

            techniques[attack_id] = {
                "name": obj["name"],
                "description": obj["description"],
                "url": ref["url"],
                "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique", False)),
                "parent_technique": parent_of.get(attack_id, None),
                "tactics": phase_names,
                "platforms": obj.get("x_mitre_platforms", []),
                "deprecated": bool(obj.get("x_mitre_deprecated", False)),
                "revoked": bool(obj.get("revoked", False)),
            }

    art_index = DictReader(
        art_index_file.readlines(),
    )
    for index in art_index:
        art_techniques.append(index["Technique #"])
        # use x-mitre-matrix to create order of tactics

    for obj in data:
        if obj["type"] == "x-mitre-matrix":
            for index, stix in enumerate(obj["tactic_refs"]):
                tactics_order[tactics[stix_id_to_mitre_id[stix]]["shortname"]] = index
            break

    return {
        "tactics": tactics,
        "techniques": techniques,
        "tactics_order": tactics_order,
        "art_techniques": art_techniques,
    }


#
# CLI
#


def flatten(list_of_lists: list[list[Any]]) -> list[Any]:
    result = []
    for x in list_of_lists:
        result.extend(x)
    return result


def create_mappings(args):
    output = args.output
    input = args.mitre_stix
    art_index = args.atomic_indexes

    open(output, "w").write(
        json.dumps(create_mitre_mappings(open(input), open(art_index)), indent=2)
    )

    print("Created mappings file...")


def layer_to_playbook(args):
    output_filename = args.output
    layer_filename = args.layer
    mappings_filename = args.mappings
    layer_colors = flatten(args.color)
    timeout_seconds = args.timeout_seconds

    mappings: MitreMappings = json.load(open(mappings_filename))
    layer: Layer = json.load(open(layer_filename))

    output: list[AtomicTestPlaybookCSVRow] = []

    if layer["domain"] != "enterprise-attack":
        raise ValueError("Only the enterprise-attack framework is supported!")

    for technique in layer["techniques"]:
        if "color" in technique and technique["color"] in layer_colors:
            technique_mapping = mappings["techniques"][technique["techniqueID"]]
            test_name = (
                technique_mapping["name"]
                if not technique_mapping["is_subtechnique"]
                else f"{mappings["techniques"][technique_mapping["parent_technique"]]["name"]} - {technique_mapping["name"]}"
            )
            if technique["techniqueID"] not in mappings["art_techniques"]:
                print(
                    f"Technique: {test_name} does not have an associated Atomic Red Team test!"
                )
                continue

            output.append(
                {
                    "TestName": test_name,
                    "InputArgs": "",
                    "Technique": technique["techniqueID"],
                    "Tactic": technique["tactic"],
                    "TimeoutSeconds": timeout_seconds,
                    "order": 0,
                }
            )
    output.sort(key=lambda x: mappings["tactics_order"][x["Tactic"]])

    for index, item in enumerate(output):
        item["order"] = index

    dict_writer = DictWriter(
        open(output_filename, "w"),
        fieldnames=AtomicTestPlaybookCSVRow.__annotations__.keys(),
    )
    dict_writer.writeheader()
    dict_writer.writerows(output)

    print("Creating playbook file from mappings...")


def cli():
    parser = argparse.ArgumentParser(
        "Atomic-Red-Team-Visualizer",
        description="A CLI tool used to convert MITRE ATT&CK navigator layers to and from Atomic Red Team Playbooks.",
    )

    subparser = parser.add_subparsers(
        title="subcommands",
        required=True,
    )

    create_mappings_cmd = subparser.add_parser(
        name="create-mappings",
        description="Creates a mappings JSON file from the MITRE enterprise attack STIX JSON and an Atomic Red Team autogenerated indeo.",
    )
    create_mappings_cmd.add_argument(
        "--mitre-stix",
        help="The path to the MITRE ATT&CK STIX JSON file (enterprise-attack.json)",
        required=True,
        type=Path
    )
    create_mappings_cmd.add_argument(
        "--atomic-indexes",
        help="The path to the Atomic Red Team indexes file, used as a list of all valid Atomic Tests (https://raw.githubusercontent.com/redcanaryco/atomic-red-team/refs/heads/master/atomics/Indexes/Indexes-CSV/index.csv)",
        required=True,
        type=Path
    )
    create_mappings_cmd.add_argument(
        "--output",
        help="The path of the output JSON file",
        required=True,
        type=Path
    )
    create_mappings_cmd.set_defaults(func=create_mappings)

    layer_to_playbook_cmd = subparser.add_parser(
        "layer-to-playbook",
        description="Converts a MITRE ATT&CK Navigator layer into an Atomic Red Team Playbook",
    )

    layer_to_playbook_cmd.add_argument(
        "--output", help="The output Atomic Red Team Playbook CSV path", required=True,
        type=Path
    )
    layer_to_playbook_cmd.add_argument(
        "--mappings",
        help="The path to the MITRE ATT&CK mappings generated by the create-mappings subcommand",
        required=True,
        type=Path
    )
    layer_to_playbook_cmd.add_argument(
        "--layer",
        help="The path to the inputted MITRE ATT&CK Navigator layer file.",
        required=True,
        type=Path
    )
    layer_to_playbook_cmd.add_argument(
        "--color",
        help="The hex color value of techniques that should be turned into an Atomic Red Team Playbook. This argument can be specified multiple times for multiple colors.",
        required=True,
        action="append",
    )
    layer_to_playbook_cmd.add_argument(
        "--timeout-seconds",
        help="Seconds to wait between each atomic test execution.",
        default=1,
        type=int,
    )
    layer_to_playbook_cmd.set_defaults(func=layer_to_playbook)

    args = parser.parse_args()

    if "func" in args:
        args.func(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    cli()
