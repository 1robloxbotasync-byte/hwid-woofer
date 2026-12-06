@echo off
set "DUMPER=C:\Users\Cheet\Desktop\robruncheat\tools\Il2cppDumper_v39\bin\Release\net8.0\Il2CppDumper.dll"
set "GA=C:\Program Files (x86)\Steam\steamapps\common\Rob Run\GameAssembly.dll"
set "MD=C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN_Data\il2cpp_data\Metadata\global-metadata.dat"
set "OUT=C:\Users\Cheet\Desktop\robruncheat\dump"
dotnet "%DUMPER%" "%GA%" "%MD%" "%OUT%"
echo EXITCODE=%errorlevel%
